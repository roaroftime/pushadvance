from typing import Set, Dict, List, Tuple, Any, Optional, TYPE_CHECKING
from collections import defaultdict
from bisect import bisect_left
import logging

from ailment import AILBlockWalker
from ailment.block import Block
from ailment.statement import Statement, Assignment, Store, Call, ConditionalJump, DirtyStatement, Jump, Label
from ailment.expression import (
    Register,
    Convert,
    Load,
    StackBaseOffset,
    Expression,
    DirtyExpression,
    VEXCCallExpression,
    Tmp,
    Const,
    BinaryOp,
    UnaryOp,
    ITE,
    MultiStatementExpression,
)

from ...engines.light import SpOffset
from ...code_location import CodeLocation, ExternalCodeLocation
from ...sim_variable import SimStackVariable, SimMemoryVariable
from ...knowledge_plugins.propagations.states import Equivalence
from ...knowledge_plugins.key_definitions import atoms
from ...knowledge_plugins.key_definitions.definition import Definition
from ...knowledge_plugins.key_definitions.constants import OP_BEFORE
from .. import Analysis, AnalysesHub
from .ailgraph_walker import AILGraphWalker
from .expression_narrower import ExpressionNarrowingWalker
from .block_simplifier import BlockSimplifier
from .ccall_rewriters import CCALL_REWRITERS
from .expression_counters import SingleExpressionCounter

if TYPE_CHECKING:
    from ailment.manager import Manager
    from angr.analyses.reaching_definitions import ReachingDefinitionsModel


_l = logging.getLogger(__name__)


class HasCallNotification(Exception):
    """
    Notifies the existence of a call statement.
    """


class AILBlockTempCollector(AILBlockWalker):
    """
    Collects any temporaries used in a block.
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.temps = set()
        self.expr_handlers[Tmp] = self._handle_Tmp

    # pylint:disable=unused-argument
    def _handle_Tmp(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement, block) -> None:
        if isinstance(expr, Tmp):
            self.temps.add(expr)


class AILStackLoadCollector(AILBlockWalker):
    """
    Collects static stack loads and conservative blockers used by an expression.
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.stack_loads = set()
        self.has_non_stack_load = False
        self.has_tmp = False
        self.has_register = False
        self.has_call = False
        self.has_dirty = False
        self.expr_handlers[Load] = self._handle_Load
        self.expr_handlers[Tmp] = self._handle_Tmp
        self.expr_handlers[Register] = self._handle_Register
        self.expr_handlers[Call] = self._handle_CallExpr
        self.expr_handlers[DirtyExpression] = self._handle_DirtyExpression
        self.expr_handlers[VEXCCallExpression] = self._handle_VEXCCallExpression

    # pylint:disable=unused-argument
    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement, block) -> None:
        if isinstance(expr.addr, StackBaseOffset):
            self.stack_loads.add((expr.addr.offset, expr.size))
        else:
            self.has_non_stack_load = True

        return AILBlockWalker._handle_Load(self, expr_idx, expr, stmt_idx, stmt, block)

    # pylint:disable=unused-argument
    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement, block) -> None:
        self.has_tmp = True

    # pylint:disable=unused-argument
    def _handle_Register(self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement, block) -> None:
        self.has_register = True

    # pylint:disable=unused-argument
    def _handle_CallExpr(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement, block) -> None:
        self.has_call = True

    # pylint:disable=unused-argument
    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement, block
    ) -> None:
        self.has_dirty = True

    # pylint:disable=unused-argument
    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement, block
    ) -> None:
        self.has_dirty = True


class _StackStoreEscapeCollector(AILBlockWalker):
    """Protect address-taken slots, including interior and statically derived addresses."""

    def __init__(self, project=None):
        super().__init__()
        self.addresses = set()
        self.opaque = False
        self._offsets = {}
        self.project = project
        self.access_ranges = []
        self.stmt_handlers[Jump] = self._handle_Jump

    def _handle_stmt(self, index, stmt, block):
        if type(stmt) not in self.stmt_handlers and not isinstance(stmt, Label):
            self.opaque = True
            return None
        return super()._handle_stmt(index, stmt, block)

    @staticmethod
    def _constant(expr):
        if not isinstance(expr, Const) or not isinstance(expr.value, int):
            return None
        return expr.value - (1 << expr.bits) if expr.value >= 1 << (expr.bits - 1) else expr.value

    def _handle_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.opaque or expr is None:
            return None
        if isinstance(expr, StackBaseOffset):
            if not isinstance(expr.offset, int):
                self.opaque = True
            else:
                self.addresses.add(expr.offset)
                self._offsets[id(expr)] = expr.offset
            return None
        if (isinstance(expr, (DirtyExpression, VEXCCallExpression, MultiStatementExpression))
                or type(expr) not in self.expr_handlers):
            self.opaque = True
            return None
        result = super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
        offset = None
        if isinstance(expr, Convert):
            offset = self._offsets.get(id(expr.operand))
            if offset is not None and expr.from_bits != expr.to_bits:
                self.opaque = True
        elif isinstance(expr, BinaryOp):
            left, right = expr.operands
            lo, ro = self._offsets.get(id(left)), self._offsets.get(id(right))
            lc, rc = self._constant(left), self._constant(right)
            if expr.op == "Add":
                if lo is not None and rc is not None:
                    offset = lo + rc
                elif ro is not None and lc is not None:
                    offset = ro + lc
            elif expr.op == "Sub" and lo is not None and rc is not None:
                offset = lo - rc
        if offset is not None:
            self.addresses.add(offset)
            self._offsets[id(expr)] = offset
        return result

    def _memory_address(self, addr, size, index, stmt, block):
        if isinstance(addr, StackBaseOffset):
            if not isinstance(addr.offset, int):
                self.opaque = True
            return
        self._handle_expr(0, addr, index, stmt, block)
        offset = self._offsets.get(id(addr))
        if offset is not None and isinstance(size, int) and size > 0:
            self.access_ranges.append((offset, offset + size))
        elif not isinstance(addr, (Const, Register, Tmp, Load)):
            # RDA tracks register/loaded pointer uses. Unresolved arithmetic
            # in an address has no reliable static footprint for this pass.
            self.opaque = True

    def _handle_Store(self, index, stmt, block):
        self._memory_address(stmt.addr, stmt.size, index, stmt, block)
        self._handle_expr(1, stmt.data, index, stmt, block)
        self._handle_expr(2, stmt.guard, index, stmt, block)
        if not isinstance(stmt.addr, StackBaseOffset) and id(stmt.data) in self._offsets:
            self.opaque = True  # An external observer can retain a pointer into the frame.

    def _handle_Load(self, ei, expr, si, stmt, block):
        self._memory_address(expr.addr, expr.size, si, stmt, block)
        self._handle_expr(1, expr.guard, si, stmt, block)
        self._handle_expr(2, expr.alt, si, stmt, block)

    def _handle_Call(self, index, stmt, block):
        # Unknown callees may retain pointers or access neighboring stack fields.
        # Only non-retaining, bounded built-ins have a sufficient footprint here.
        from ...procedures.libc.memcpy import memcpy  # pylint:disable=import-outside-toplevel
        from ...procedures.libc.memset import memset  # pylint:disable=import-outside-toplevel

        if (stmt.args is None or len(stmt.args) != 3 or self.project is None
                or not isinstance(stmt.target, Const) or not self.project.is_hooked(stmt.target.value)):
            self.opaque = True
            return None
        procedure = self.project.hooked_by(stmt.target.value)
        if type(procedure) not in (memcpy, memset):
            self.opaque = True
            return None
        length = stmt.args[2]
        if (not isinstance(length, Const) or not isinstance(length.value, int)
                or not 0 <= length.value < 1 << (self.project.arch.bits - 1)):
            self.opaque = True
            return None
        self._handle_expr(0, stmt.target, index, stmt, block)
        result = super()._handle_Call(index, stmt, block)
        pointers = stmt.args[:1] if type(procedure) is memset else stmt.args[:2]
        for pointer in pointers:
            offset = self._offsets.get(id(pointer))
            if offset is not None:
                self.access_ranges.append((offset, offset + length.value))
            elif not isinstance(pointer, Const):
                self.opaque = True
        return result

    def _handle_CallExpr(self, ei, expr, si, stmt, block):
        return self._handle_Call(si, expr, block)

    def _handle_Jump(self, index, stmt, block):
        return self._handle_expr(0, stmt.target, index, stmt, block)

    def _handle_Return(self, index, stmt, block):
        result = super()._handle_Return(index, stmt, block)
        if any(id(expr) in self._offsets for expr in (stmt.ret_exprs or ())):
            self.opaque = True
        return result


class AILSimplifier(Analysis):
    """
    Perform function-level simplifications.
    """

    def __init__(
        self,
        func,
        func_graph=None,
        remove_dead_memdefs=False,
        stack_arg_offsets: Optional[Set[Tuple[int, int]]] = None,
        unify_variables=False,
        ail_manager: Optional["Manager"] = None,
        gp: Optional[int] = None,
        narrow_expressions=False,
        only_consts=False,
        fold_callexprs_into_conditions=False,
        use_callee_saved_regs_at_return=True,
        allow_global_dead_ass_elim=False,
        ail_propagator_init_values=None
    ):
        self.func = func
        self.func_graph = func_graph if func_graph is not None else func.graph
        self._reaching_definitions: Optional["ReachingDefinitionsModel"] = None
        self._propagator = None
        self.allow_global_dead_ass_elim = allow_global_dead_ass_elim
        self.ail_propagator_init_values = ail_propagator_init_values

        self._remove_dead_memdefs = remove_dead_memdefs
        self._stack_arg_offsets = stack_arg_offsets
        self._unify_vars = unify_variables
        self._ail_manager = ail_manager
        self._gp = gp
        self._narrow_expressions = narrow_expressions
        self._only_consts = only_consts
        self._fold_callexprs_into_conditions = fold_callexprs_into_conditions
        self._use_callee_saved_regs_at_return = use_callee_saved_regs_at_return

        self._calls_to_remove: Set[CodeLocation] = set()
        self._assignments_to_remove: Set[CodeLocation] = set()
        self._dead_stack_store_groups_checked = False
        self._hammocks_to_collapse = []
        self.blocks = {}  # Mapping nodes to simplified blocks

        self.simplified: bool = False
        self._simplify()

    def _simplify(self):
        if self._narrow_expressions:
            _l.debug("Narrowing expressions")
            narrowed_exprs = self._narrow_exprs()
            self.simplified |= narrowed_exprs
            if narrowed_exprs:
                _l.debug("... expressions narrowed")
                self._rebuild_func_graph()
                self._clear_cache()

        _l.debug("Folding expressions")
        folded_exprs = self._fold_exprs()
        self.simplified |= folded_exprs
        if folded_exprs:
            _l.debug("... expressions folded")
            self._rebuild_func_graph()
            # reaching definition analysis results are no longer reliable
            self._clear_cache()

        if self._only_consts:
            return

        _l.debug("Rewriting ccalls")
        ccalls_rewritten = self._rewrite_ccalls()
        self.simplified |= ccalls_rewritten
        if ccalls_rewritten:
            _l.debug("... ccalls rewritten")
            self._rebuild_func_graph()
            self._clear_cache()

        if self._unify_vars:
            _l.debug("Removing dead assignments")
            r = self._remove_dead_assignments()
            if r:
                _l.debug("... dead assignments removed")
                self.simplified = True
                self._rebuild_func_graph()
                self._collapse_dead_hammocks()
                self._clear_cache()

            _l.debug("Unifying local variables")
            r = self._unify_local_variables()
            if r:
                _l.debug("... local variables unified")
                self.simplified = True
                self._rebuild_func_graph()

            # _fold_call_exprs() may set self._calls_to_remove, which will be honored in _remove_dead_assignments()
            _l.debug("Folding call expressions")
            r = self._fold_call_exprs()
            if r:
                _l.debug("... call expressions folded")
                self.simplified = True
                self._rebuild_func_graph()

        _l.debug("Removing redundant successor assignments")
        r = self._remove_redundant_successor_assignments()
        if r:
            _l.debug("... redundant successor assignments removed")
            self.simplified = True
            self._rebuild_func_graph()
            self._remove_jump_only_successor_blocks(self.func_graph, r)
            self._clear_cache()

        _l.debug("Removing dead assignments")
        r = self._remove_dead_assignments()
        if r:
            _l.debug("... dead assignments removed")
            self.simplified = True
            self._rebuild_func_graph()
            self._collapse_dead_hammocks()

    def _rebuild_func_graph(self):
        def _handler(node):
            return self.blocks.get(node, None)

        AILGraphWalker(self.func_graph, _handler, replace_nodes=True).walk()
        self.blocks = {}

    @classmethod
    def remove_redundant_successor_assignments_from_graph(cls, ail_graph) -> bool:
        simplifier = cls.__new__(cls)
        simplifier.func_graph = ail_graph
        simplifier.blocks = {}

        updated_blocks = simplifier._remove_redundant_successor_assignments()
        if not updated_blocks:
            return False

        simplifier._rebuild_func_graph()
        simplifier._remove_jump_only_successor_blocks(ail_graph, updated_blocks)
        return True

    def _compute_reaching_definitions(self) -> "ReachingDefinitionsModel":
        # Computing reaching definitions or return the cached one
        if self._reaching_definitions is not None:
            return self._reaching_definitions
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.func,
            func_graph=self.func_graph,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=self._use_callee_saved_regs_at_return,
            #track_tmps=True,
        ).model
        self._reaching_definitions = rd
        return rd

    def _compute_propagation(self, immediate_stmt_removal: bool = False):
        # Propagate expressions or return the existing result
        if self._propagator is not None:
            return self._propagator
        prop = self.project.analyses.Propagator(
            func=self.func,
            func_graph=self.func_graph,
            gp=self._gp,
            only_consts=self._only_consts,
            reaching_definitions=self._compute_reaching_definitions(),
            immediate_stmt_removal=immediate_stmt_removal,
            ail_propagator_init_values=self.ail_propagator_init_values
        )
        self._propagator = prop
        return prop

    def _clear_cache(self) -> None:
        self._propagator = None
        self._reaching_definitions = None

    def _clear_propagator_cache(self) -> None:
        self._propagator = None

    def _clear_reaching_definitions_cache(self) -> None:
        self._reaching_definitions = None

    #
    # Expression narrowing
    #

    def _narrow_exprs(self) -> bool:
        """
        A register may be used with full width even when only the lower bytes are really needed. This results in the
        incorrect determination of wider variables while the actual variable is narrower (e.g., int64 vs char). This
        optimization narrows a register definition if all its uses are narrower than the definition itself.
        """

        narrowed = False

        addr_and_idx_to_block: Dict[Tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        rd = self._compute_reaching_definitions()
        sorted_defs = sorted(rd.all_definitions, key=lambda d: d.codeloc, reverse=True)
        for def_ in (d_ for d_ in sorted_defs if d_.codeloc.context is None):
            if isinstance(def_.atom, atoms.Register):
                needs_narrowing, to_size, use_exprs = self._narrowing_needed(def_, rd, addr_and_idx_to_block)
                if needs_narrowing:
                    # replace the definition
                    if not isinstance(def_.codeloc, ExternalCodeLocation):
                        old_block = addr_and_idx_to_block.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
                        if old_block is None:
                            # this definition might be inside a callee function, which is why the block does not exist
                            # ignore it
                            continue

                        the_block = self.blocks.get(old_block, old_block)
                        stmt = the_block.statements[def_.codeloc.stmt_idx]
                        r, new_block = False, None
                        if isinstance(stmt, Assignment) and isinstance(stmt.dst, Register):
                            tags = dict(stmt.dst.tags)
                            tags["reg_name"] = self.project.arch.translate_register_name(
                                def_.atom.reg_offset, size=to_size
                            )
                            tags["write_size"] = stmt.dst.size
                            new_assignment_dst = Register(
                                stmt.dst.idx,
                                None,
                                def_.atom.reg_offset,
                                to_size * self.project.arch.byte_width,
                                **tags,
                            )
                            new_assignment_src = Convert(
                                stmt.src.idx,  # FIXME: This is a hack
                                stmt.src.bits,
                                to_size * self.project.arch.byte_width,
                                False,
                                stmt.src,
                                **stmt.src.tags,
                            )
                            r, new_block = BlockSimplifier._replace_and_build(
                                the_block,
                                {
                                    def_.codeloc: {
                                        stmt.dst: new_assignment_dst,
                                        stmt.src: new_assignment_src,
                                    }
                                },
                                replace_assignment_dsts=True,
                                replace_loads=True,
                            )
                        elif isinstance(stmt, Call):
                            if stmt.ret_expr is not None:
                                tags = dict(stmt.ret_expr.tags)
                                tags["reg_name"] = self.project.arch.translate_register_name(
                                    def_.atom.reg_offset, size=to_size
                                )
                                new_retexpr = Register(
                                    stmt.ret_expr.idx,
                                    None,
                                    def_.atom.reg_offset,
                                    to_size * self.project.arch.byte_width,
                                    **tags,
                                )
                                r, new_block = BlockSimplifier._replace_and_build(
                                    the_block, {def_.codeloc: {stmt.ret_expr: new_retexpr}}
                                )
                        if not r:
                            # couldn't replace the definition...
                            continue
                        self.blocks[old_block] = new_block

                    # replace all uses if necessary
                    for use_loc, (use_type, use_expr_tpl) in use_exprs:
                        if isinstance(use_expr_tpl[0], Register) and to_size == use_expr_tpl[0].size:
                            # don't replace registers to the same registers
                            continue

                        old_block = addr_and_idx_to_block.get((use_loc.block_addr, use_loc.block_idx))
                        the_block = self.blocks.get(old_block, old_block)

                        if use_type in {"expr", "mask", "convert"}:
                            # the first used expr
                            use_expr_0 = use_expr_tpl[0]
                            tags = dict(use_expr_0.tags)
                            tags["reg_name"] = self.project.arch.translate_register_name(
                                def_.atom.reg_offset, size=to_size
                            )
                            new_use_expr_0 = Register(
                                use_expr_0.idx,
                                None,
                                def_.atom.reg_offset,
                                to_size * self.project.arch.byte_width,
                                **tags,
                            )

                            # the second used expr (if it exists)
                            if len(use_expr_tpl) == 2:
                                use_expr_1 = use_expr_tpl[1]
                                assert isinstance(use_expr_1, BinaryOp)
                                con = use_expr_1.operands[1]
                                assert isinstance(con, Const)
                                new_use_expr_1 = BinaryOp(
                                    use_expr_1.idx,
                                    use_expr_1.op,
                                    [
                                        new_use_expr_0,
                                        Const(con.idx, con.variable, con.value, new_use_expr_0.bits, **con.tags),
                                    ],
                                    use_expr_1.signed,
                                    floating_point=use_expr_1.floating_point,
                                    rounding_mode=use_expr_1.rounding_mode,
                                    **use_expr_1.tags,
                                )

                                if use_expr_1.size > new_use_expr_1.size:
                                    new_use_expr_1 = Convert(
                                        None,
                                        new_use_expr_1.bits,
                                        use_expr_1.bits,
                                        False,
                                        new_use_expr_1,
                                        **new_use_expr_1.tags,
                                    )

                                r, new_block = BlockSimplifier._replace_and_build(
                                    the_block, {use_loc: {use_expr_1: new_use_expr_1}}
                                )
                            elif len(use_expr_tpl) == 1:
                                if use_expr_0.size > new_use_expr_0.size:
                                    new_use_expr_0 = Convert(
                                        None,
                                        new_use_expr_0.bits,
                                        use_expr_0.bits,
                                        False,
                                        new_use_expr_0,
                                        **new_use_expr_0.tags,
                                    )

                                r, new_block = BlockSimplifier._replace_and_build(
                                    the_block, {use_loc: {use_expr_0: new_use_expr_0}}
                                )
                            else:
                                _l.warning("Nothing to replace at %s.", use_loc)
                                r = False
                                new_block = None
                        elif use_type == "binop-convert":
                            use_expr_0 = use_expr_tpl[0]
                            tags = dict(use_expr_0.tags)
                            tags["reg_name"] = self.project.arch.translate_register_name(
                                def_.atom.reg_offset, size=to_size
                            )
                            new_use_expr_0 = Register(
                                use_expr_0.idx,
                                None,
                                def_.atom.reg_offset,
                                to_size * self.project.arch.byte_width,
                                **tags,
                            )

                            use_expr_1: BinaryOp = use_expr_tpl[1]
                            # build the new use_expr_1
                            new_use_expr_1_operands = {}
                            if use_expr_1.operands[0] is use_expr_0:
                                new_use_expr_1_operands[0] = new_use_expr_0
                                other_operand = use_expr_1.operands[1]
                            else:
                                new_use_expr_1_operands[1] = new_use_expr_0
                                other_operand = use_expr_1.operands[0]
                            use_expr_2: Convert = use_expr_tpl[2]
                            if other_operand.bits == use_expr_2.from_bits:
                                new_other_operand = Convert(
                                    None, use_expr_2.from_bits, use_expr_2.to_bits, False, other_operand
                                )
                            else:
                                # Some operations, like Sar and Shl, have operands with different sizes
                                new_other_operand = other_operand

                            if 0 in new_use_expr_1_operands:
                                new_use_expr_1_operands[1] = new_other_operand
                            else:
                                new_use_expr_1_operands[0] = new_other_operand

                            # build new use_expr_1
                            new_use_expr_1 = BinaryOp(
                                use_expr_1.idx,
                                use_expr_1.op,
                                [new_use_expr_1_operands[0], new_use_expr_1_operands[1]],
                                use_expr_1.signed,
                                bits=to_size * 8,
                                floating_point=use_expr_1.floating_point,
                                rounding_mode=use_expr_1.rounding_mode,
                                **use_expr_1.tags,
                            )

                            # first remove the old conversion
                            r, new_block = BlockSimplifier._replace_and_build(
                                the_block, {use_loc: {use_expr_2: use_expr_2.operand}}
                            )
                            # then replace use_expr_1
                            if r:
                                r, new_block = BlockSimplifier._replace_and_build(
                                    new_block, {use_loc: {use_expr_1: new_use_expr_1}}
                                )
                        else:
                            raise TypeError(f'Unsupported use_type value "{use_type}"')

                        if not r:
                            _l.warning("Failed to replace use-expr at %s.", use_loc)
                        else:
                            self.blocks[old_block] = new_block

                    narrowed = True

        return narrowed

    def _narrowing_needed(
        self, def_, rd, addr_and_idx_to_block
    ) -> Tuple[bool, Optional[int], Optional[List[Tuple[CodeLocation, Tuple[str, Tuple[Expression, ...]]]]]]:
        def_size = def_.size
        # find its uses
        use_and_exprs = rd.all_uses.get_uses_with_expr(def_)

        all_used_sizes = set()
        used_by: List[Tuple[CodeLocation, Tuple[str, Tuple[Expression, ...]]]] = []

        for loc, expr in use_and_exprs:
            old_block = addr_and_idx_to_block.get((loc.block_addr, loc.block_idx), None)
            if old_block is None:
                # missing a block for whatever reason
                return False, None, None

            block = self.blocks.get(old_block, old_block)
            if loc.stmt_idx >= len(block.statements):
                # missing a statement for whatever reason
                return False, None, None
            stmt = block.statements[loc.stmt_idx]

            expr_size, used_by_exprs = self._extract_expression_effective_size(stmt, expr)
            if expr_size is None:
                # it's probably used in full width
                return False, None, None

            all_used_sizes.add(expr_size)
            used_by.append((loc, used_by_exprs))

        if len(all_used_sizes) == 1 and next(iter(all_used_sizes)) < def_size:
            return True, next(iter(all_used_sizes)), used_by

        return False, None, None

    def _extract_expression_effective_size(
        self, statement, expr
    ) -> Tuple[Optional[int], Optional[Tuple[str, Tuple[Expression, ...]]]]:
        """
        Determine the effective size of an expression when it's used.
        """

        walker = ExpressionNarrowingWalker(expr)
        walker.walk_statement(statement)
        if not walker.operations:
            if expr is None:
                return None, None
            return expr.size, ("expr", (expr,))

        first_op = walker.operations[0]
        if isinstance(first_op, Convert):
            return first_op.to_bits // self.project.arch.byte_width, ("convert", (first_op,))
        if isinstance(first_op, BinaryOp):
            second_op = None
            if len(walker.operations) >= 2:
                second_op = walker.operations[1]
            if (
                first_op.op == "And"
                and isinstance(first_op.operands[1], Const)
                and (second_op is None or isinstance(second_op, BinaryOp) and isinstance(second_op.operands[1], Const))
            ):
                mask = first_op.operands[1].value
                if mask == 0xFF:
                    return 1, ("mask", (first_op, second_op)) if second_op is not None else ("mask", (first_op,))
                if mask == 0xFFFF:
                    return 2, ("mask", (first_op, second_op)) if second_op is not None else ("mask", (first_op,))
                if mask == 0xFFFF_FFFF:
                    return 4, ("mask", (first_op, second_op)) if second_op is not None else ("mask", (first_op,))
            if (
                (first_op.operands[0] is expr or first_op.operands[1] is expr)
                and first_op.op not in {"Shr", "Sar"}
                and isinstance(second_op, Convert)
                and second_op.from_bits == expr.bits
            ):
                return min(expr.bits, second_op.to_bits) // self.project.arch.byte_width, (
                    "binop-convert",
                    (expr, first_op, second_op),
                )

        if expr is None:
            return None, None
        return expr.size, ("expr", (expr,))

    #
    # Expression folding
    #

    def _fold_exprs(self):
        """
        Fold expressions: Fold assigned expressions that are only used once.
        """

        # propagator
        propagator = self._compute_propagation(immediate_stmt_removal=True)
        replacements = propagator.replacements

        # take replacements and rebuild the corresponding blocks
        replacements_by_block_addrs_and_idx = defaultdict(dict)
        for codeloc, reps in replacements.items():
            if reps:
                replacements_by_block_addrs_and_idx[(codeloc.block_addr, codeloc.block_idx)][codeloc] = reps

        if not replacements_by_block_addrs_and_idx:
            return False

        blocks_by_addr_and_idx = {(node.addr, node.idx): node for node in self.func_graph.nodes()}

        if self._stack_arg_offsets:
            insn_addrs_using_stack_args = {ins_addr for ins_addr, _ in self._stack_arg_offsets}
        else:
            insn_addrs_using_stack_args = None

        replaced = False
        for (block_addr, block_idx), reps in replacements_by_block_addrs_and_idx.items():
            block = blocks_by_addr_and_idx[(block_addr, block_idx)]

            # only replace loads if there are stack arguments in this block
            replace_loads = insn_addrs_using_stack_args is not None and {
                stmt.ins_addr for stmt in block.statements
            }.intersection(insn_addrs_using_stack_args)

            #r, new_block = BlockSimplifier._replace_and_build(block, reps, gp=self._gp, replace_loads=replace_loads)
            #allow load replacement for deobfuscation
            r, new_block = BlockSimplifier._replace_and_build(block, reps, gp=self._gp, replace_loads=True)
            replaced |= r
            self.blocks[block] = new_block

        if replaced:
            # blocks have been rebuilt - expression propagation results are no longer reliable
            self._clear_cache()
        return replaced

    #
    # Unifying local variables
    #

    def _unify_local_variables(self) -> bool:
        """
        Find variables that are definitely equivalent and then eliminate unnecessary copies.
        """

        simplified = False

        prop = self._compute_propagation()
        if not prop.model.equivalence:
            return simplified

        addr_and_idx_to_block: Dict[Tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        equivalences: Dict[Any, Set[Equivalence]] = defaultdict(set)
        atom_by_loc = set()
        for eq in prop.model.equivalence:
            equivalences[eq.atom1].add(eq)
            atom_by_loc.add((eq.codeloc, eq.atom1))

        # sort keys to ensure a reproducible result
        sorted_loc_and_atoms = sorted(atom_by_loc, key=lambda x: x[0])

        for _, atom in sorted_loc_and_atoms:
            eqs = equivalences[atom]
            if len(eqs) > 1:
                continue

            eq = next(iter(eqs))

            # Acceptable equivalence classes:
            #
            # stack variable == register
            # register variable == register
            # stack variable == Conv(register, M->N)
            # global variable == register
            #
            # Equivalence is generally created at assignment sites. Therefore, eq.atom0 is the definition and
            # eq.atom1 is the use.
            the_def = None
            if isinstance(eq.atom0, SimMemoryVariable):  # covers both Stack and Global variables
                if isinstance(eq.atom1, Register):
                    # stack_var == register or global_var == register
                    to_replace = eq.atom1
                    to_replace_is_def = False
                elif isinstance(eq.atom1, Convert) and isinstance(eq.atom1.operand, Register):
                    # stack_var == Conv(register, M->N)
                    to_replace = eq.atom1.operand
                    to_replace_is_def = False
                else:
                    continue

            elif isinstance(eq.atom0, Register):
                if isinstance(eq.atom1, Register):
                    # register == register
                    if self.project.arch.is_artificial_register(eq.atom0.reg_offset, eq.atom0.size):
                        to_replace = eq.atom0
                        to_replace_is_def = True
                    else:
                        to_replace = eq.atom1
                        to_replace_is_def = False
                else:
                    continue

            else:
                continue

            # find the definition of this register
            rd = self._compute_reaching_definitions()
            if to_replace_is_def:
                # find defs
                defs = []
                for def_ in rd.all_definitions:
                    if def_.codeloc == eq.codeloc:
                        if isinstance(to_replace, SimStackVariable):
                            if isinstance(def_.atom, atoms.MemoryLocation) and isinstance(
                                def_.atom.addr, atoms.SpOffset
                            ):
                                if to_replace.offset == def_.atom.addr.offset:
                                    defs.append(def_)
                        elif isinstance(to_replace, Register):
                            if isinstance(def_.atom, atoms.Register) and to_replace.reg_offset == def_.atom.reg_offset:
                                defs.append(def_)
                if len(defs) != 1:
                    continue
                the_def = defs[0]
            else:
                # find uses
                defs = rd.all_uses.get_uses_by_location(eq.codeloc)
                if len(defs) != 1:
                    # there are multiple defs for this register - we do not support replacing all of them
                    continue
                for def_ in defs:
                    def_: Definition
                    if isinstance(def_.atom, atoms.Register) and def_.atom.reg_offset == to_replace.reg_offset:
                        # found it!
                        the_def = def_
                        break
            if the_def is None:
                continue
            if the_def.codeloc.context:
                # the definition is in a callee function
                continue

            if isinstance(the_def.codeloc, ExternalCodeLocation):
                # this is a function argument. we enter a slightly different logic and try to eliminate copies of this
                # argument if
                # (a) the on-stack or in-register copy of it has never been modified in this function
                # (b) the function argument register has never been updated.
                #     TODO: we may loosen requirement (b) once we have real register versioning in AIL.
                defs = [def_ for def_ in rd.all_definitions if def_.codeloc == eq.codeloc]
                all_uses_with_def = None
                replace_with = None
                remove_initial_assignment = None

                if defs and len(defs) == 1:
                    arg_copy_def = defs[0]
                    if (
                        isinstance(arg_copy_def.atom, atoms.MemoryLocation)
                        and isinstance(arg_copy_def.atom.addr, SpOffset)
                        or isinstance(arg_copy_def.atom, atoms.Register)
                    ):
                        # found the copied definition (either a stack variable or a register variable)

                        # Make sure there is no other write to this stack location if the copy is a stack variable
                        if isinstance(arg_copy_def.atom, atoms.MemoryLocation):
                            if any(
                                (def_ != arg_copy_def and def_.atom == arg_copy_def.atom)
                                for def_ in rd.all_definitions
                                if isinstance(def_.atom, atoms.MemoryLocation)
                            ):
                                continue

                            # Make sure the register is never updated across this function
                            if any(
                                (def_ != the_def and self._register_atoms_overlap(def_.atom, the_def.atom))
                                for def_ in rd.all_definitions
                                if isinstance(def_.atom, atoms.Register)
                            ):
                                continue

                        # find all its uses
                        all_arg_copy_var_uses: Set[Tuple[CodeLocation, Any]] = set(
                            rd.all_uses.get_uses_with_expr(arg_copy_def)
                        )
                        all_uses_with_def = set()

                        should_abort = False
                        for use in all_arg_copy_var_uses:
                            used_expr = use[1]
                            if used_expr is not None and used_expr.size != arg_copy_def.size:
                                should_abort = True
                                break
                            all_uses_with_def.add((arg_copy_def, use))
                        if should_abort:
                            continue

                        # to_replace = Load(None, StackBaseOffset(None, self.project.arch.bits, eq.atom0.offset),
                        #                  eq.atom0.size, endness=self.project.arch.memory_endness)
                        replace_with = eq.atom1
                        remove_initial_assignment = True

                if all_uses_with_def is None:
                    continue

            else:
                if (
                    eq.codeloc.block_addr == the_def.codeloc.block_addr
                    and eq.codeloc.block_idx == the_def.codeloc.block_idx
                ):
                    # the definition and the eq location are within the same block, and the definition is before
                    # the eq location.
                    if eq.codeloc.stmt_idx < the_def.codeloc.stmt_idx:
                        continue
                else:
                    # the definition is in the predecessor block of the eq
                    eq_block = next(
                        iter(
                            bb
                            for bb in self.func_graph
                            if bb.addr == eq.codeloc.block_addr and bb.idx == eq.codeloc.block_idx
                        )
                    )
                    eq_block_preds = set(self.func_graph.predecessors(eq_block))
                    if not any(
                        pred.addr == the_def.codeloc.block_addr and pred.idx == the_def.codeloc.block_idx
                        for pred in eq_block_preds
                    ):
                        continue

                if isinstance(eq.atom0, SimStackVariable):
                    # create the memory loading expression
                    new_idx = None if self._ail_manager is None else next(self._ail_manager.atom_ctr)
                    replace_with = Load(
                        new_idx,
                        StackBaseOffset(None, self.project.arch.bits, eq.atom0.offset),
                        eq.atom0.size,
                        endness=self.project.arch.memory_endness,
                    )
                elif isinstance(eq.atom0, SimMemoryVariable) and isinstance(eq.atom0.addr, int):
                    # create the memory loading expression
                    new_idx = None if self._ail_manager is None else next(self._ail_manager.atom_ctr)
                    replace_with = Load(
                        new_idx,
                        Const(None, None, eq.atom0.addr, self.project.arch.bits),
                        eq.atom0.size,
                        endness=self.project.arch.memory_endness,
                    )
                elif isinstance(eq.atom0, Register):
                    if isinstance(eq.atom1, Register):
                        if self.project.arch.is_artificial_register(eq.atom0.reg_offset, eq.atom0.size):
                            replace_with = eq.atom1
                        else:
                            replace_with = eq.atom0
                    else:
                        raise RuntimeError("Unsupported atom1 type %s." % type(eq.atom1))
                else:
                    raise RuntimeError("Unsupported atom0 type %s." % type(eq.atom0))

                to_replace_def = the_def

                # find all uses of this definition
                # we make a copy of the set since we may touch the set (uses) when replacing expressions
                all_uses: Set[Tuple[CodeLocation, Any]] = set(rd.all_uses.get_uses_with_expr(to_replace_def))
                # make sure none of these uses are phi nodes (depends on more than one def)
                all_uses_with_unique_def = set()
                for use_and_expr in all_uses:
                    use_loc, used_expr = use_and_expr
                    defs_and_exprs = rd.all_uses.get_uses_by_location(use_loc, exprs=True)
                    filtered_defs = {def_ for def_, expr_ in defs_and_exprs if expr_ == used_expr}
                    if len(filtered_defs) == 1:
                        all_uses_with_unique_def.add(use_and_expr)
                    else:
                        # optimization: break early
                        break

                if len(all_uses) != len(all_uses_with_unique_def):
                    # only when all uses are determined by the same definition will we continue with the simplification
                    continue

                # one more check: there can be at most one assignment in all these use locations
                assignment_ctr = 0
                for use_loc, used_expr in all_uses:
                    block = addr_and_idx_to_block[(use_loc.block_addr, use_loc.block_idx)]
                    stmt = block.statements[use_loc.stmt_idx]
                    if isinstance(stmt, Assignment):
                        assignment_ctr += 1
                if assignment_ctr > 1:
                    continue

                all_uses_with_def = {(to_replace_def, use_and_expr) for use_and_expr in all_uses}

                remove_initial_assignment = False  # expression folding will take care of it

            # ensure the uses we consider are all after the eq location
            filtered_all_uses_with_def = []
            for def_, use_and_expr in all_uses_with_def:
                u = use_and_expr[0]
                if (
                    u.block_addr == eq.codeloc.block_addr
                    and u.block_idx == eq.codeloc.block_idx
                    and u.stmt_idx < eq.codeloc.stmt_idx
                ):
                    # this use happens before the assignment - ignore it
                    continue
                filtered_all_uses_with_def.append((def_, use_and_expr))
            all_uses_with_def = filtered_all_uses_with_def

            if not all_uses_with_def:
                # definitions without uses may simply be our data-flow analysis being incorrect. do not remove them.
                continue

            # TODO: We can only replace all these uses with the stack variable if the stack variable isn't
            # TODO: re-assigned of a new value. Perform this check.

            # replace all uses
            all_uses_replaced = True
            for def_, use_and_expr in all_uses_with_def:
                u, used_expr = use_and_expr
                if u == eq.codeloc:
                    # skip the very initial assignment location
                    continue
                old_block = addr_and_idx_to_block.get((u.block_addr, u.block_idx), None)
                if old_block is None:
                    continue
                if used_expr is None:
                    all_uses_replaced = False
                    continue

                # ensure the expression that we want to replace with is still up-to-date
                replace_with_original_def = self._find_atom_def_at(replace_with, rd, def_.codeloc)
                if replace_with_original_def is not None and not self._check_atom_last_def(
                    replace_with, u, rd, replace_with_original_def
                ):
                    all_uses_replaced = False
                    continue

                # if there is an updated block, use it
                the_block = self.blocks.get(old_block, old_block)
                stmt: Statement = the_block.statements[u.stmt_idx]

                replace_with_copy = replace_with.copy()
                if used_expr.size != replace_with_copy.size:
                    new_idx = None if self._ail_manager is None else next(self._ail_manager.atom_ctr)
                    replace_with_copy = Convert(
                        new_idx,
                        replace_with_copy.bits,
                        used_expr.bits,
                        False,
                        replace_with_copy,
                    )

                r, new_block = self._replace_expr_and_update_block(
                    the_block, u.stmt_idx, stmt, def_, u, used_expr, replace_with_copy
                )
                if r:
                    self.blocks[old_block] = new_block
                else:
                    # failed to replace a use - we need to keep the initial assignment!
                    all_uses_replaced = False
                simplified |= r

            if all_uses_replaced and remove_initial_assignment:
                # the initial statement can be removed
                self._assignments_to_remove.add(eq.codeloc)

        if simplified:
            self._clear_cache()
        return simplified

    @staticmethod
    def _find_atom_def_at(atom, rd, codeloc: CodeLocation) -> Optional[Definition]:
        if isinstance(atom, Register):
            defs = rd.get_defs(atom, codeloc, OP_BEFORE)
            return next(iter(defs)) if len(defs) == 1 else None

        return None

    @staticmethod
    def _check_atom_last_def(atom, codeloc, rd, the_def) -> bool:
        if isinstance(atom, Register):
            defs = rd.get_defs(atom, codeloc, OP_BEFORE)
            for d in defs:
                if d.codeloc != the_def.codeloc:
                    return False

        return True

    @staticmethod
    def _register_atoms_overlap(reg0: atoms.Register, reg1: atoms.Register) -> bool:
        return reg0.reg_offset < reg1.reg_offset + reg1.size and reg1.reg_offset < reg0.reg_offset + reg0.size

    #
    # Folding call expressions
    #

    @staticmethod
    def _is_expr_using_temporaries(expr: Expression) -> bool:
        walker = AILBlockTempCollector()
        walker.walk_expression(expr)
        return len(walker.temps) > 0

    @staticmethod
    def _is_stmt_using_temporaries(stmt: Statement) -> bool:
        walker = AILBlockTempCollector()
        walker.walk_statement(stmt)
        return len(walker.temps) > 0

    def _fold_call_exprs(self) -> bool:
        """
        Fold a call expression (statement) into other statements if the return value of the call expression (statement)
        is only used once, and the use site and the call site belongs to the same supernode.

        Example::

            s1 = func();
            s0 = s1;
            if (s0) ...

        after folding, it will be transformed to::

            s0 = func();
            if (s0) ...

        s0 can be folded into the condition, which means this example can further be transformed to::

            if (func()) ...

        this behavior is controlled by fold_callexprs_into_conditions. This to avoid cases where func() is called more
        than once after simplification and graph structuring where conditions might be duplicated (e.g., in Dream).
        In such cases, the one-use expression folder in RegionSimplifier will perform this transformation.
        """
        return False
        simplified = False

        prop = self._compute_propagation()
        if not prop.model.equivalence:
            return simplified

        addr_and_idx_to_block: Dict[Tuple[int, int], Block] = {}
        for block in self.func_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block

        def_locations_to_remove: Set[CodeLocation] = set()
        updated_use_locations: Set[CodeLocation] = set()

        eq: Equivalence
        for eq in prop.model.equivalence:
            # register variable == Call
            if isinstance(eq.atom0, Register):
                call_addr: Optional[int]
                if isinstance(eq.atom1, Call):
                    # register variable = Call
                    call: Expression = eq.atom1
                    call_addr = call.target.value if isinstance(call.target, Const) else None
                elif isinstance(eq.atom1, Convert) and isinstance(eq.atom1.operand, Call):
                    # register variable = Convert(Call)
                    call = eq.atom1
                    call_addr = call.operand.target.value if isinstance(call.operand.target, Const) else None
                else:
                    continue

                if self._is_expr_using_temporaries(call):
                    continue

                if eq.codeloc in updated_use_locations:
                    # this def is now created by an updated use. the corresponding statement will be updated in the end.
                    # we must rerun Propagator to get an updated definition (and Equivalence)
                    continue

                # find the definition of this register
                rd = self._compute_reaching_definitions()
                defs = [
                    d
                    for d in rd.all_definitions
                    if d.codeloc == eq.codeloc
                    and isinstance(d.atom, atoms.Register)
                    and d.atom.reg_offset == eq.atom0.reg_offset
                ]
                if not defs or len(defs) > 1:
                    continue
                the_def: Definition = defs[0]

                # find all uses of this definition
                all_uses: Set[Tuple[CodeLocation, Any]] = set(rd.all_uses.get_uses_with_expr(the_def))

                if len(all_uses) != 1:
                    continue
                u, used_expr = next(iter(all_uses))
                if used_expr is None:
                    continue

                if u in def_locations_to_remove:
                    # this use site has been altered by previous folding attempts. the corresponding statement will be
                    # removed in the end. in this case, this Equivalence is probably useless, and we must rerun
                    # Propagator to get an updated Equivalence.
                    continue

                if not self._fold_callexprs_into_conditions:
                    # check the statement and make sure it's not a conditional jump
                    the_block = addr_and_idx_to_block[(u.block_addr, u.block_idx)]
                    if isinstance(the_block.statements[u.stmt_idx], ConditionalJump):
                        continue

                # check if the use and the definition is within the same supernode
                super_node_blocks = self._get_super_node_blocks(
                    addr_and_idx_to_block[(the_def.codeloc.block_addr, the_def.codeloc.block_idx)]
                )
                if u.block_addr not in {b.addr for b in super_node_blocks}:
                    continue

                # check if the register has been overwritten by statements in between the def site and the use site
                usesite_atom_defs = set(rd.get_defs(the_def.atom, u, OP_BEFORE))
                if len(usesite_atom_defs) != 1:
                    continue
                usesite_atom_def = next(iter(usesite_atom_defs))
                if usesite_atom_def != the_def:
                    continue

                # check if any atoms that the call relies on has been overwritten by statements in between the def site
                # and the use site.
                defsite_all_expr_uses = set(rd.all_uses.get_uses_by_location(the_def.codeloc))
                defsite_used_atoms = set()
                for dd in defsite_all_expr_uses:
                    defsite_used_atoms.add(dd.atom)
                usesite_expr_def_outdated = False
                for defsite_expr_atom in defsite_used_atoms:
                    usesite_expr_uses = set(rd.get_defs(defsite_expr_atom, u, OP_BEFORE))
                    if not usesite_expr_uses:
                        # the atom is not defined at the use site - it's fine
                        continue
                    defsite_expr_uses = set(rd.get_defs(defsite_expr_atom, the_def.codeloc, OP_BEFORE))
                    if usesite_expr_uses != defsite_expr_uses:
                        # special case: ok if this atom is assigned to at the def site and has not been overwritten
                        if len(usesite_expr_uses) == 1:
                            usesite_expr_use = next(iter(usesite_expr_uses))
                            if usesite_expr_use.atom == defsite_expr_atom and (
                                usesite_expr_use.codeloc == the_def.codeloc
                                or usesite_expr_use.codeloc.block_addr == call_addr
                            ):
                                continue
                        usesite_expr_def_outdated = True
                        break
                if usesite_expr_def_outdated:
                    continue

                # check if there are any calls in between the def site and the use site
                if self._count_calls_in_supernodeblocks(super_node_blocks, the_def.codeloc, u) > 0:
                    continue

                # replace all uses
                old_block = addr_and_idx_to_block.get((u.block_addr, u.block_idx), None)
                if old_block is None:
                    continue

                # if there is an updated block, use that
                the_block = self.blocks.get(old_block, old_block)
                stmt: Statement = the_block.statements[u.stmt_idx]

                if isinstance(eq.atom0, Register):
                    src = used_expr
                    dst: Expression = call

                    if src.bits != dst.bits:
                        dst = Convert(None, dst.bits, src.bits, False, dst)
                else:
                    continue

                # ensure what we are going to replace only appears once
                expr_ctr = SingleExpressionCounter(stmt, src)
                if expr_ctr.count > 1:
                    continue

                if hasattr(stmt, 'data') and stmt.data.depth>16:
                    continue
                replaced, new_block = self._replace_expr_and_update_block(
                    the_block, u.stmt_idx, stmt, the_def, u, src, dst
                )

                if replaced:
                    self.blocks[old_block] = new_block
                    # this call has been folded to the use site. we can remove this call.
                    self._calls_to_remove.add(eq.codeloc)
                    simplified = True
                    def_locations_to_remove.add(eq.codeloc)
                    updated_use_locations.add(u)

        # no need to clear the cache at the end of this method
        return simplified

    def _get_super_node_blocks(self, start_node: Block) -> List[Block]:
        lst: List[Block] = [start_node]
        while True:
            b = lst[-1]
            successors = list(self.func_graph.successors(b))
            if len(successors) == 0:
                break
            if len(successors) == 1:
                succ = successors[0]
                # check its predecessors
                succ_predecessors = list(self.func_graph.predecessors(succ))
                if len(succ_predecessors) == 1:
                    lst.append(succ)
                else:
                    break
            else:
                # too many successors
                break
        return lst

    def _replace_expr_and_update_block(
        self, block, stmt_idx, stmt, the_def, codeloc, src_expr, dst_expr
    ) -> Tuple[bool, Optional[Block]]:
        replaced, new_stmt = stmt.replace(src_expr, dst_expr)
        if replaced:
            new_block = block.copy()
            new_block.statements = block.statements[::]
            new_block.statements[stmt_idx] = new_stmt

            # update the uses
            rd = self._compute_reaching_definitions()
            rd.all_uses.remove_use(the_def, codeloc, expr=src_expr)
            return True, new_block

        return False, None

    def _remove_redundant_successor_assignments(self) -> Set[Block]:
        """
        Remove duplicate stack-local stores at the beginning of a single-predecessor successor block.

        This handles patterns where one edge out of a conditional block starts with a stack-local store that was
        already performed in the predecessor before the branch, and the statements between the two stores cannot
        clobber either the destination or the stack loads used by the source expression.
        """

        updated_blocks = set()

        for pred in list(self.func_graph.nodes()):
            pred_block = self.blocks.get(pred, pred)
            if not isinstance(pred_block, Block) or not pred_block.statements:
                continue

            for succ in list(self.func_graph.successors(pred)):
                if pred is succ:
                    continue

                if len(list(self.func_graph.predecessors(succ))) != 1:
                    continue

                succ_block = self.blocks.get(succ, succ)
                if not isinstance(succ_block, Block) or not succ_block.statements:
                    continue

                first_stmt_idx = self._first_nonlabel_statement_index(succ_block)
                if first_stmt_idx is None:
                    continue

                first_stmt = succ_block.statements[first_stmt_idx]
                if self._find_redundant_predecessor_store(pred_block, first_stmt) is None:
                    continue

                new_block = succ_block.copy()
                new_block.statements = succ_block.statements[:first_stmt_idx] + succ_block.statements[first_stmt_idx + 1 :]
                self.blocks[succ] = new_block
                updated_blocks.add(new_block)

        return updated_blocks

    @classmethod
    def _remove_jump_only_successor_blocks(cls, ail_graph, candidates: Set[Block]) -> bool:
        updated = False

        for node in list(candidates):
            if node not in ail_graph:
                continue

            jump_stmt = cls._single_jump_statement_with_optional_labels(node)
            if jump_stmt is None or not isinstance(jump_stmt.target, Const):
                continue

            preds = list(pred for pred in ail_graph.predecessors(node) if pred is not node)
            succs = list(succ for succ in ail_graph.successors(node) if succ is not node)
            if len(preds) != 1 or len(succs) != 1:
                continue

            pred = preds[0]
            succ = succs[0]
            if ail_graph.out_degree[pred] != 2 or not pred.statements:
                continue

            last_stmt = pred.statements[-1]
            if not isinstance(last_stmt, ConditionalJump):
                continue

            if not cls._replace_conditional_jump_target(last_stmt, node.addr, succ.addr):
                continue

            ail_graph.add_edge(pred, succ)
            ail_graph.remove_node(node)
            updated = True

        return updated

    @staticmethod
    def _replace_conditional_jump_target(cond_jump_stmt: ConditionalJump, old_addr: int, new_addr: int) -> bool:
        updated = False

        if isinstance(cond_jump_stmt.true_target, Const) and cond_jump_stmt.true_target.value == old_addr:
            cond_jump_stmt.true_target.value = new_addr
            updated = True
        if isinstance(cond_jump_stmt.false_target, Const) and cond_jump_stmt.false_target.value == old_addr:
            cond_jump_stmt.false_target.value = new_addr
            updated = True

        return updated

    @staticmethod
    def _first_nonlabel_statement_index(block: Block) -> Optional[int]:
        for idx, stmt in enumerate(block.statements):
            if not isinstance(stmt, Label):
                return idx
        return None

    @staticmethod
    def _single_jump_statement_with_optional_labels(block: Block) -> Optional[Jump]:
        if not block.statements:
            return None

        if not all(isinstance(stmt, Label) for stmt in block.statements[:-1]):
            return None

        stmt = block.statements[-1]
        return stmt if isinstance(stmt, Jump) else None

    def _find_redundant_predecessor_store(self, pred_block: Block, stmt: Statement) -> Optional[int]:
        dst_range = self._static_stack_store_range(stmt)
        if dst_range is None:
            return None

        src_ranges = self._safe_stack_loads_for_redundant_store(stmt)
        if src_ranges is None:
            return None

        for idx in range(len(pred_block.statements) - 1, -1, -1):
            pred_stmt = pred_block.statements[idx]
            if not self._same_static_stack_store(pred_stmt, stmt):
                continue

            if any(
                self._stmt_may_clobber_stack_ranges(s, dst_range, src_ranges)
                for s in pred_block.statements[idx + 1 :]
            ):
                continue

            return idx

        return None

    def _safe_stack_loads_for_redundant_store(self, stmt: Statement) -> Optional[Set[Tuple[int, int]]]:
        if not isinstance(stmt, Store):
            return None

        if self._static_stack_store_range(stmt) is None:
            return None

        if getattr(stmt, "guard", None) is not None:
            return None

        if self._statement_has_call_exprs(stmt):
            return None

        collector = AILStackLoadCollector()
        collector.walk_expression(stmt.data)
        if (
            collector.has_tmp
            or collector.has_register
            or collector.has_call
            or collector.has_dirty
            or collector.has_non_stack_load
        ):
            return None

        return collector.stack_loads

    @staticmethod
    def _static_stack_store_range(stmt: Statement) -> Optional[Tuple[int, int]]:
        if not isinstance(stmt, Store):
            return None

        if getattr(stmt, "guard", None) is not None:
            return None

        if isinstance(stmt.addr, StackBaseOffset):
            return stmt.addr.offset, stmt.size

        return None

    def _same_static_stack_store(self, stmt0: Statement, stmt1: Statement) -> bool:
        range0 = self._static_stack_store_range(stmt0)
        range1 = self._static_stack_store_range(stmt1)
        if range0 is None or range1 is None or range0 != range1:
            return False

        if getattr(stmt0, "endness", None) != getattr(stmt1, "endness", None):
            return False

        return stmt0.data == stmt1.data

    def _stmt_may_clobber_stack_ranges(
        self, stmt: Statement, dst_range: Tuple[int, int], src_ranges: Set[Tuple[int, int]]
    ) -> bool:
        if isinstance(stmt, (Call, DirtyStatement)):
            return True

        if self._statement_has_call_exprs(stmt):
            return True

        collector = AILStackLoadCollector()
        collector.walk_statement(stmt)
        if collector.has_call or collector.has_dirty:
            return True

        if isinstance(stmt, Store):
            store_range = self._static_stack_store_range(stmt)
            if store_range is None:
                return True

            if self._stack_ranges_overlap(store_range, dst_range):
                return True

            if any(self._stack_ranges_overlap(store_range, src_range) for src_range in src_ranges):
                return True

        return False

    @staticmethod
    def _stack_ranges_overlap(range0: Tuple[int, int], range1: Tuple[int, int]) -> bool:
        off0, size0 = range0
        off1, size1 = range1
        return off0 < off1 + size1 and off1 < off0 + size0

    def _remove_dead_assignments(self) -> bool:
        stmts_to_remove_per_block: Dict[Tuple[int, int], Set[int]] = defaultdict(set)

        # Find all statements that should be removed
        mask = (1 << self.project.arch.bits) - 1

        rd = self._compute_reaching_definitions()
        # Use the first, current RDA model in this simplifier invocation. Later
        # call folding/unification may have changed the graph without refreshing it.
        if self._remove_dead_memdefs and not getattr(self, "_dead_stack_store_groups_checked", False):
            self._dead_stack_store_groups_checked = True
            for block_key, indices in self._dead_stack_store_groups(rd).items():
                stmts_to_remove_per_block[block_key].update(indices)
        stackarg_offsets = (
            {(tpl[1] & mask) for tpl in self._stack_arg_offsets} if self._stack_arg_offsets is not None else None
        )
        # a callee that is handed the address of a local may read what lies behind it: the fields of a struct, the
        # elements of a buffer.  reaching definitions do not see those reads, so a store such as
        # ``sa.sin_port = htons(1234)`` before ``bind(s, &sa, 16)`` has no use and used to be removed here.
        # how far an object extends is not known, but it ends before the next address that is handed out, so
        # stores between two such addresses are kept.  (above the highest one the frame's own overhead begins,
        # and that is where a VM pushes its scratch values while the frame is being set up and torn down.)
        from .stack_temp_forwarding import escaped_stack_offsets  # pylint:disable=import-outside-toplevel

        escape_blocks = [self.blocks.get(old_block, old_block) for old_block in self.func_graph.nodes()]
        leaving = escaped_stack_offsets(escape_blocks, leaving_only=True,
                                        static_stores_leave=not self.allow_global_dead_ass_elim)
        lowest_escape = min(leaving) if leaving else None
        highest_escape = self._end_of_highest_escaped_object(escape_blocks, leaving)
        sign_bit = 1 << (self.project.arch.bits - 1)

        def may_go_when_unused(def_: Definition) -> bool:
            # we do not remove references to global memory regions no matter what
            if isinstance(def_.atom, atoms.MemoryLocation) and isinstance(def_.atom.addr, int):
                if not self.allow_global_dead_ass_elim:
                    return False
            if (
                lowest_escape is not None
                and isinstance(def_.atom, atoms.MemoryLocation)
                and isinstance(def_.atom.addr, atoms.SpOffset)
                and isinstance(def_.atom.addr.offset, int)
            ):
                offset = def_.atom.addr.offset & mask
                if offset & sign_bit:
                    offset -= 1 << self.project.arch.bits
                if lowest_escape <= offset < highest_escape:
                    return False
            if isinstance(def_.atom, atoms.MemoryLocation):
                if not self._remove_dead_memdefs:
                    # we always remove definitions for stack arguments
                    if stackarg_offsets is not None and isinstance(def_.atom.addr, atoms.SpOffset):
                        if (def_.atom.addr.offset & mask) not in stackarg_offsets:
                            return False
                    else:
                        return False
            return True

        blocks_by_key = {}
        for old_block in self.func_graph.nodes():
            block = self.blocks.get(old_block, old_block)
            if isinstance(block, Block):
                blocks_by_key[block.addr, block.idx] = block

        def_: Definition
        for def_ in rd.all_definitions:
            if def_.dummy:
                continue
            if not may_go_when_unused(def_):
                continue

            uses = rd.all_uses.get_uses(def_)

            if not uses:
                if not isinstance(def_.codeloc, ExternalCodeLocation):
                    block = blocks_by_key.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
                    if (block is not None and def_.codeloc.stmt_idx is not None
                            and 0 <= def_.codeloc.stmt_idx < len(block.statements)
                            and not self._is_static_definition(def_)
                            and self._is_pointer_store(block.statements[def_.codeloc.stmt_idx])):
                        continue
                    stmts_to_remove_per_block[(def_.codeloc.block_addr, def_.codeloc.block_idx)].add(
                        def_.codeloc.stmt_idx
                    )

        dead_hammocks = []
        if getattr(self.project, "ail_remove_dead_definition_cycles", True):
            dead, dead_hammocks = self._dead_definition_cycles(rd, may_go_when_unused)
            for block_key, indices in dead.items():
                stmts_to_remove_per_block[block_key].update(indices)

        for codeloc in self._calls_to_remove | self._assignments_to_remove:
            # this call can be removed. make sure it exists in stmts_to_remove_per_block
            stmts_to_remove_per_block[codeloc.block_addr, codeloc.block_idx].add(codeloc.stmt_idx)

        simplified = False

        # Remove the statements
        for old_block in self.func_graph.nodes():
            # if there is an updated block, use it
            block = self.blocks.get(old_block, old_block)

            if not isinstance(block, Block):
                continue

            if (block.addr, block.idx) not in stmts_to_remove_per_block:
                continue

            new_statements = []
            stmts_to_remove = stmts_to_remove_per_block[(block.addr, block.idx)]

            if not stmts_to_remove:
                continue

            for idx, stmt in enumerate(block.statements):
                if idx in stmts_to_remove and not isinstance(stmt, DirtyStatement):
                    if isinstance(stmt, (Assignment, Store)):
                        # Skip Assignment and Store statements
                        # if this statement triggers a call, it should only be removed if it's in self._calls_to_remove
                        codeloc = CodeLocation(block.addr, idx, ins_addr=stmt.ins_addr, block_idx=block.idx)
                        if codeloc in self._assignments_to_remove:
                            # it should be removed
                            simplified = True
                            continue

                        if self._statement_has_call_exprs(stmt):
                            if codeloc in self._calls_to_remove:
                                # it has a call and must be removed
                                simplified = True
                                continue
                        else:
                            # no calls. remove it
                            simplified = True
                            continue
                    elif isinstance(stmt, Call):
                        codeloc = CodeLocation(block.addr, idx, ins_addr=stmt.ins_addr, block_idx=block.idx)
                        if codeloc in self._calls_to_remove:
                            # this call can be removed
                            simplified = True
                            continue

                        if stmt.ret_expr is not None:
                            # the return expr is not used. it should not have return expr
                            if stmt.fp_ret_expr is not None:
                                # maybe its fp_ret_expr is used?
                                stmt = stmt.copy()
                                stmt.ret_expr = stmt.fp_ret_expr
                                stmt.fp_ret_expr = None
                            else:
                                # clear ret_expr
                                stmt = stmt.copy()
                                stmt.ret_expr = None
                                simplified = True
                    else:
                        # Should not happen!
                        raise NotImplementedError()

                new_statements.append(stmt)

            new_block = block.copy()
            new_block.statements = new_statements
            self.blocks[old_block] = new_block

        # a branch nothing depends on: its head jumps straight to where its arms meet.  the arms themselves are
        # taken out of the graph once it has been rebuilt (_collapse_dead_hammocks)
        if dead_hammocks:
            heads = {head: target for head, target, _ in dead_hammocks}
            for old_block in self.func_graph.nodes():
                block = self.blocks.get(old_block, old_block)
                if not isinstance(block, Block) or (block.addr, block.idx) not in heads or not block.statements:
                    continue
                last = block.statements[-1]
                if not isinstance(last, ConditionalJump):
                    continue
                merge_addr, merge_idx = heads[block.addr, block.idx]
                new_block = block.copy()
                new_block.statements = block.statements[:-1] + [
                    Jump(last.idx, Const(None, None, merge_addr, self.project.arch.bits), target_idx=merge_idx,
                         **last.tags)
                ]
                self.blocks[old_block] = new_block
                simplified = True
            self._hammocks_to_collapse.extend(dead_hammocks)

        return simplified

    @staticmethod
    def _is_static_definition(def_) -> bool:
        """The definition is of memory at a known static address (where a store through a pointer ended up)."""
        return isinstance(def_.atom, atoms.MemoryLocation) and isinstance(def_.atom.addr, int)

    @staticmethod
    def _is_pointer_store(stmt) -> bool:
        """
        A store whose address is read from somewhere -- a slot, a register, a temporary -- and not spelled out.

        Who reads what such a store writes is not something the recorded uses settle: where the pointer is
        handed on in the same roundabout way, the reader is a callee.  samples/blaster_vmp writes
        ``timeout.tv_usec = 0`` through a pointer the VM keeps in one slot and gives ``select()`` the struct
        through another; the only use on record was a temporary nobody read, and when that went, the store
        went.  Once the address has been propagated into it, it is an ordinary stack store and the rules for
        those decide.  (A pointer that reaching definitions resolved to a static address is no such case: the
        callers let those go as they let any store to static memory go.)
        """
        if not isinstance(stmt, Store):
            return False

        def reads(node, depth=0):
            if depth > 100 or isinstance(node, (Load, Register, Tmp)):
                return True
            if isinstance(node, (Const, StackBaseOffset)):
                return False
            operands = getattr(node, "operands", None)
            if isinstance(operands, (list, tuple)):
                return any(reads(op, depth + 1) for op in operands)
            operand = getattr(node, "operand", None)
            if operand is not None:
                return reads(operand, depth + 1)
            return True  # something else: not an address that is spelled out

        return reads(stmt.addr)

    def _collapse_dead_hammocks(self) -> None:
        """Take the arms of the branches that _remove_dead_assignments found dead out of the (rebuilt) graph."""
        hammocks, self._hammocks_to_collapse = self._hammocks_to_collapse, []
        if not hammocks:
            return
        by_key = {(b.addr, b.idx): b for b in self.func_graph.nodes() if isinstance(b, Block)}
        collapsed = []
        for head_key, target_key, gone_keys in hammocks:
            head, target = by_key.get(head_key), by_key.get(target_key)
            gone = [by_key.get(k) for k in gone_keys]
            if head is None or target is None or any(a is None for a in gone):
                continue
            if not head.statements or not isinstance(head.statements[-1], Jump):
                continue
            inside = set(gone) | {head}
            if any(pred not in inside for arm in gone for pred in self.func_graph.predecessors(arm)):
                continue
            self.func_graph.remove_nodes_from(gone)
            for succ in list(self.func_graph.successors(head)):
                if succ is not target:
                    self.func_graph.remove_edge(head, succ)
            self.func_graph.add_edge(head, target)
            collapsed.append(head_key)

        # what is left of a branch is a head that jumps to the one block that follows it.  make one block of
        # them: the passes that carry a value from a store to its use look no further than the block
        for head_key in collapsed:
            for _ in range(len(by_key) + 1):
                head = next((b for b in self.func_graph.nodes()
                             if isinstance(b, Block) and (b.addr, b.idx) == head_key), None)
                if head is None or not self._merge_with_only_successor(head):
                    break

    def _merge_with_only_successor(self, block: Block) -> bool:
        """
        Join `block` and the block after it if neither can be reached or left in any other way.  The joined block
        keeps the address of the first.
        """
        graph = self.func_graph
        succs = list(graph.successors(block))
        if len(succs) != 1:
            return False
        nxt = succs[0]
        if nxt is block or not isinstance(nxt, Block) or graph.in_degree(nxt) != 1:
            return False
        if not block.statements or not isinstance(block.statements[-1], Jump):
            # a block that ends in a call has to end there: call sites are made from the last statement of a
            # block (samples/just_if_dolphin_themida lost the arguments of scanf and printf)
            return False
        first = block.statements[:-1]
        second = list(nxt.statements)
        while second and isinstance(second[0], Label):
            second.pop(0)
        merged = block.copy(statements=first + second)
        preds = [(pred, data) for pred, _, data in graph.in_edges(block, data=True)]
        outs = [(succ, data) for _, succ, data in graph.out_edges(nxt, data=True)]
        graph.remove_node(block)
        graph.remove_node(nxt)
        graph.add_node(merged)
        for pred, data in preds:
            graph.add_edge(merged if pred is block or pred is nxt else pred, merged, **data)
        for succ, data in outs:
            graph.add_edge(merged, merged if succ is block or succ is nxt else succ, **data)
        return True

    def _tmp_users(self, blocks) -> Dict[Tuple, Set[Tuple]]:
        """
        For every assignment to a temporary that could be removed: the statements that may read what it assigns
        (key of the assignment -> keys of the readers, both as (block address, block index, statement index)).

        Temporaries are meant to live inside one block, but what comes out of the VM front end reads some of
        them blocks later, so this does not go by order: every statement that reads the temporary counts as a
        reader of every assignment to it.  That can only keep too much.
        """

        def tmps_read(node, out, depth=0):
            if depth > 300:
                raise RecursionError()
            if isinstance(node, Tmp):
                out.add(node.tmp_idx)
                return
            for attr in ("operands", "args", "ret_exprs"):
                children = getattr(node, attr, None)
                if isinstance(children, (list, tuple)):
                    for child in children:
                        if isinstance(child, (Expression, Statement)):
                            tmps_read(child, out, depth + 1)
            for attr in ("operand", "addr", "data", "src", "condition", "target", "true_target", "false_target",
                         "ret_expr", "fp_ret_expr", "cond", "iftrue", "iffalse", "guard", "alt", "dirty_expr",
                         "expr"):
                child = getattr(node, attr, None)
                if isinstance(child, (Expression, Statement)):
                    tmps_read(child, out, depth + 1)
            dst = getattr(node, "dst", None)
            if isinstance(dst, Expression) and not isinstance(dst, Tmp):
                tmps_read(dst, out, depth + 1)

        readers: Dict[int, Set[Tuple]] = defaultdict(set)
        assignments: Dict[int, List[Tuple]] = defaultdict(list)
        unknown: Set[int] = set()
        try:
            for (addr, idx), block in blocks.items():
                opaque = any(isinstance(stmt, DirtyStatement) for stmt in block.statements)
                for i, stmt in enumerate(block.statements):
                    if isinstance(stmt, DirtyStatement):
                        continue
                    read: Set[int] = set()
                    tmps_read(stmt, read)
                    for tmp_idx in read:
                        readers[tmp_idx].add((addr, idx, i))
                    if isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp):
                        if opaque or stmt.tags.get("volatile", False) or self._statement_has_call_exprs(stmt):
                            # nothing is known about what a dirty statement in the block reads
                            unknown.add(stmt.dst.tmp_idx) if opaque else None
                        else:
                            assignments[stmt.dst.tmp_idx].append((addr, idx, i))
        except RecursionError:
            return {}
        users: Dict[Tuple, Set[Tuple]] = {}
        for tmp_idx, keys in assignments.items():
            if tmp_idx in unknown:
                continue
            for key in keys:
                users[key] = readers.get(tmp_idx, set())
        return users

    def _hammocks(self, blocks) -> Dict[Tuple[int, Optional[int], int], Tuple[Tuple, List[Tuple]]]:
        """
        The two-way branches whose arms do nothing but run into the same block again: the location of the
        conditional jump -> (key of the block where the arms meet, keys of the blocks of the arms).  An arm is
        a chain of blocks with one way in and one way out; it may be empty (``if (c) { ... }``).
        """
        graph = self.func_graph
        key_of = {}
        for old_block in graph.nodes():
            block = self.blocks.get(old_block, old_block)
            if isinstance(block, Block):
                key_of[old_block] = (block.addr, block.idx)

        def arm_from(node, head):
            chain = []
            seen = {head}
            while node is not None and node not in seen:
                if graph.in_degree(node) != 1:
                    return chain, node  # where the arms meet
                if graph.out_degree(node) != 1 or node not in key_of:
                    return None, None
                seen.add(node)
                chain.append(node)
                node = next(iter(graph.successors(node)))
            return None, None

        found = {}
        for head in graph.nodes():
            if head not in key_of:
                continue
            block = blocks.get(key_of[head])
            if block is None or not block.statements or not isinstance(block.statements[-1], ConditionalJump):
                continue
            succs = list(graph.successors(head))
            if len(succs) != 2 or head in succs:
                continue
            arm_a, merge_a = arm_from(succs[0], head)
            arm_b, merge_b = arm_from(succs[1], head)
            if arm_a is None or arm_b is None or merge_a is not merge_b or merge_a is head:
                continue
            if merge_a not in key_of or not (arm_a or arm_b) or set(arm_a) & set(arm_b):
                continue
            jump_key = key_of[head] + (len(block.statements) - 1,)
            found[jump_key] = (key_of[merge_a], [key_of[n] for n in arm_a], [key_of[n] for n in arm_b])
        return found

    @staticmethod
    def _registers_read(node, out, depth=0):
        if depth > 300:
            raise RecursionError()
        if isinstance(node, Register):
            out.append(node)
            return
        for attr in ("operands", "args", "ret_exprs"):
            children = getattr(node, attr, None)
            if isinstance(children, (list, tuple)):
                for child in children:
                    if isinstance(child, (Expression, Statement)):
                        AILSimplifier._registers_read(child, out, depth + 1)
        for attr in ("operand", "addr", "data", "src", "condition", "target", "true_target", "false_target",
                     "ret_expr", "fp_ret_expr", "cond", "iftrue", "iffalse", "guard", "alt", "dirty_expr", "expr"):
            child = getattr(node, attr, None)
            if isinstance(child, (Expression, Statement)):
                AILSimplifier._registers_read(child, out, depth + 1)
        dst = getattr(node, "dst", None)
        if isinstance(dst, Expression) and not isinstance(dst, Register):
            AILSimplifier._registers_read(dst, out, depth + 1)

    @staticmethod
    def _with_copies_resolved(path: List[Statement], stmt: Statement) -> Statement:
        """
        `stmt`, which is executed after the statements of `path`, with every register it reads replaced by what
        that register was last assigned on the path, where that is a constant, a stack address or a load from
        the stack that nothing on the path can have changed since.  ``rax = r13`` after ``r13 = Load(sp-32)``
        becomes ``rax = Load(sp-32)``: two arms of a branch can say the same thing in these two ways.
        """
        for _ in range(64):
            regs: List[Register] = []
            try:
                AILSimplifier._registers_read(stmt, regs)
            except RecursionError:
                return stmt
            for reg in regs:
                value = None
                stores: List[Store] = []
                for earlier in reversed(path):
                    if isinstance(earlier, Call) or isinstance(earlier, DirtyStatement):
                        break
                    if isinstance(earlier, Store):
                        if not isinstance(earlier.addr, (Const, StackBaseOffset)) or not isinstance(earlier.size, int):
                            break
                        stores.append(earlier)
                        continue
                    if not isinstance(earlier, Assignment):
                        continue
                    if isinstance(earlier.src, Call):
                        break
                    dst = earlier.dst
                    if isinstance(dst, Register) and dst.reg_offset < reg.reg_offset + reg.size \
                            and reg.reg_offset < dst.reg_offset + dst.size:
                        if dst.reg_offset == reg.reg_offset and dst.size == reg.size:
                            value = earlier.src
                        break
                if value is None:
                    continue
                if isinstance(value, Load):
                    if not isinstance(value.addr, StackBaseOffset) or not isinstance(value.size, int):
                        continue
                    lo, hi = value.addr.offset, value.addr.offset + value.size
                    if any(isinstance(st.addr, StackBaseOffset) and st.addr.offset < hi and lo < st.addr.offset + st.size
                           for st in stores):
                        continue
                elif not isinstance(value, (Const, StackBaseOffset)):
                    continue
                try:
                    replaced, new_stmt = stmt.replace(reg, value)
                except Exception:  # pylint:disable=broad-except
                    continue
                if replaced and new_stmt is not None:
                    stmt = new_stmt
                    break
            else:
                return stmt
        return stmt

    def _arms_keep_the_same(self, head: Block, arm_a: List[Block], arm_b: List[Block], kept) -> bool:
        """
        Whether the two arms of a branch do the same once the statements nobody needs are gone: the statements
        that stay (`kept` says which) are pairwise alike, registers that only carry a value from further up
        looked through.
        """
        lists = []
        for arm in (arm_a, arm_b):
            path = list(head.statements[:-1])
            staying = []
            for block in arm:
                for i, stmt in enumerate(block.statements):
                    if isinstance(stmt, (Label, Jump)):
                        continue
                    if kept((block.addr, block.idx, i)):
                        staying.append(self._with_copies_resolved(path, stmt))
                    path.append(stmt)
            lists.append(staying)
        if len(lists[0]) != len(lists[1]):
            return False
        try:
            return all(x.likes(y) for x, y in zip(*lists))
        except Exception:  # pylint:disable=broad-except
            return False

    def _dead_definition_cycles(self, rd, may_go_when_unused):
        """
        Assignments and stores that are used, but only to compute one another.

        The loop above removes a definition without uses, and the next round removes what only that one used, so
        a chain of dead values goes link by link.  A ring never does: Themida keeps a running value in its context
        and folds something into it after every handler,

            g = g + junk0;  eax = g + junk1;  g = eax ^ junk2;  ...

        and every one of these has a use -- the next one.  (samples/newstar_infect_themida: 171 lines, most of
        them this.)  So: a statement is needed if something that cannot be removed uses what it defines -- a call,
        a jump, a return, a store that has to stay -- or if a needed statement does.  What is left over is dead,
        rings included.

        Only statements the loop above could remove are considered (the same test decides), and only assignments
        and stores without a call in them.

        A jump is not always something that cannot be removed.  Themida's handlers branch on the junk they
        compute, and all the two arms do is compute more of it before they meet again:

            if (g - 71 > 166) { junk -= a; } else { h = b; junk -= c; }

        (samples/smt_no_solve_themida: thirteen of these around a three-line loop body.)  Such a branch is
        needed only if one of its arms holds something that is; if neither does, it goes together with what
        only its condition used.  Only branches whose arms run straight into the same block again are looked
        at, so no loop and no exit is ever decided here.

        The same holds when both arms keep something but keep the same: ``rax = r13`` in one and
        ``rax = Load(sp-32)`` in the other, after ``r13 = Load(sp-32)`` further up, is one statement the front
        end's tracing has put on both sides of a junk branch.  Then one arm stays.

        :return:    block key -> indices of the dead statements, and the dead branches as (key of the head
                    block, key of the block the head goes to from now on, keys of the blocks that go).
        """
        blocks = {}
        for old_block in self.func_graph.nodes():
            block = self.blocks.get(old_block, old_block)
            if isinstance(block, Block):
                blocks[block.addr, block.idx] = block

        def stmt_key(loc):
            return loc.block_addr, loc.block_idx, loc.stmt_idx

        defs_at = defaultdict(list)
        has_to_stay = set()
        for def_ in rd.all_definitions:
            if def_.dummy or isinstance(def_.codeloc, ExternalCodeLocation) or def_.codeloc.stmt_idx is None:
                continue
            key = stmt_key(def_.codeloc)
            if may_go_when_unused(def_):
                defs_at[key].append(def_)
            else:
                has_to_stay.add(key)

        candidates = {}
        for key, defs in defs_at.items():
            if key in has_to_stay:
                continue
            block = blocks.get(key[:2])
            if block is None or not 0 <= key[2] < len(block.statements):
                continue
            stmt = block.statements[key[2]]
            if (not isinstance(stmt, (Assignment, Store)) or isinstance(stmt, DirtyStatement)
                    or stmt.tags.get("volatile", False) or self._statement_has_call_exprs(stmt)):
                continue
            if self._is_pointer_store(stmt) and not all(self._is_static_definition(def_) for def_ in defs):
                continue
            candidates[key] = defs

        # reaching definitions do not follow temporaries here; without these, every ``t5 = g + 1`` would be a
        # statement that has to stay and would keep what it reads
        tmp_users = self._tmp_users(blocks) if getattr(self.project, "ail_remove_dead_tmp_rings", True) else {}
        for key in tmp_users:
            if key not in has_to_stay:
                candidates.setdefault(key, [])

        # the branches that could go, and what would keep each of them
        hammocks = {}
        if getattr(self.project, "ail_remove_dead_hammocks", True):
            hammocks = self._hammocks(blocks)
        live_jumps = set()
        for jump_key, (_, arm_a, arm_b) in list(hammocks.items()):
            head = blocks[jump_key[:2]]
            if self._statement_has_call_exprs(head.statements[-1]):
                del hammocks[jump_key]
                continue
            for arm_key in arm_a + arm_b:
                for i, stmt in enumerate(blocks[arm_key].statements):
                    if not isinstance(stmt, (Label, Jump)) and arm_key + (i,) not in candidates:
                        # a call, a store that has to stay, something unknown: this branch decides something
                        live_jumps.add(jump_key)
        if not candidates:
            return {}, []

        # statement -> the candidates whose values it reads
        sources = defaultdict(set)
        for key, defs in candidates.items():
            for def_ in defs:
                for use in rd.all_uses.get_uses(def_):
                    sources[stmt_key(use)].add(key)
            for user in tmp_users.get(key, ()):
                sources[user].add(key)
        if not sources and not hammocks:
            return {}, []

        needed = set()
        pending = []

        def need_what_it_reads(user):
            for key in sources.get(user, ()):
                if key not in needed:
                    needed.add(key)
                    pending.append(key)

        for user in list(sources):
            if user not in candidates and (user not in hammocks or user in live_jumps):
                need_what_it_reads(user)
        while True:
            while pending:
                need_what_it_reads(pending.pop())
            # a branch whose arms differ in what is needed of them is needed, and so is what its condition reads
            for jump_key, (_, arm_a, arm_b) in hammocks.items():
                if jump_key in live_jumps:
                    continue
                if not self._arms_keep_the_same(blocks[jump_key[:2]], [blocks[k] for k in arm_a],
                                                [blocks[k] for k in arm_b], needed.__contains__):
                    live_jumps.add(jump_key)
                    need_what_it_reads(jump_key)
            if not pending:
                break

        dead = defaultdict(set)
        for addr, block_idx, index in candidates.keys() - needed:
            dead[addr, block_idx].add(index)
        # of a dead branch one arm stays (the one with fewer blocks, to have a rule): whatever is needed of it
        # is in the other one too
        dead_hammocks = []
        for jump_key, (merge, arm_a, arm_b) in hammocks.items():
            if jump_key in live_jumps:
                continue
            stays, goes = (arm_a, arm_b) if (len(arm_a), arm_a) <= (len(arm_b), arm_b) else (arm_b, arm_a)
            if any(key in needed for arm_key in stays + goes for key in
                   (arm_key + (i,) for i in range(len(blocks[arm_key].statements)))):
                if not stays:
                    stays, goes = goes, stays
                dead_hammocks.append((jump_key[:2], stays[0], goes))
            else:
                dead_hammocks.append((jump_key[:2], merge, stays + goes))
        self._ring_state = (blocks, candidates, sources, needed, hammocks, live_jumps)  # for debugging
        return dead, dead_hammocks

    @staticmethod
    def _end_of_highest_escaped_object(blocks, leaving) -> Optional[int]:
        """
        Where the protection of stack objects that are handed to someone else ends (exclusive).

        An object ends before the next address that is handed out, which settles all but the highest one.  Of
        that one, what is protected is the run of fields the function stores right above its address and does
        not read back itself: ``sa.sin_family = AF_INET; sa.sin_port = ...; connect(s, &sa, 16)`` in
        samples/blaster_vmp, where ``sa`` is the highest object passed to a call.  The run ends

        * at the next object the function indexes into (a stack address used as the base of a computed
          access): the socket array of that sample starts 16 bytes above ``sa``;
        * at the first slot the function reads directly: a field that only a callee looks at is not read here,
          a slot of the VM is;
        * if the object's first field is not stored at all, right there; and after a gap of more than
          FIELD_GAP bytes without a store.  A struct has fields nobody sets
          (``STARTUPINFO`` between ``cb`` and ``dwFlags``), but in samples/huffman_vmp the highest object
          handed out is an array at -1032, the next indexed base is at -56, and in between, from -256 up, lies
          the scratch area of the VM with 592 stores -- flag words and copies that all had to stay (1,682 lines
          for 125).

        Any stack address used as a value would be too generous a bound in the first place: the frame address
        that the stack cookie is xor-ed with is one.
        """
        if not leaving:
            return None
        from .stack_temp_forwarding import indexed_stack_bases, _expressions  # pylint:disable=import-outside-toplevel

        highest = max(leaving)
        above = [o for o in indexed_stack_bases(blocks) if highest < o < 0]
        limit = min(above) if above else 0

        stores = set()
        read_bytes = set()
        for block in blocks:
            for stmt in getattr(block, "statements", ()):
                if isinstance(stmt, Store) and isinstance(stmt.addr, StackBaseOffset) and isinstance(stmt.size, int):
                    if highest <= stmt.addr.offset < limit:
                        stores.add((stmt.addr.offset, stmt.size))
                for node in _expressions(stmt):
                    if isinstance(node, Load) and isinstance(node.addr, StackBaseOffset)                             and isinstance(node.size, int) and highest <= node.addr.offset < limit:
                        read_bytes.update(range(node.addr.offset, node.addr.offset + node.size))

        end = highest
        for offset, size in sorted(stores):
            # the run starts with the object's first field; further up a stretch nobody stores is a hole in
            # the struct (what follows the object at some distance is the frame's own overhead: the cookie)
            if offset - end > (AILSimplifier.FIELD_GAP if end > highest else 8):
                break
            if any(byte in read_bytes for byte in range(offset, offset + size)):
                break
            end = max(end, offset + size)
        return min(end, limit)

    FIELD_GAP = 64  # bytes between two fields of one struct that nobody stores

    @staticmethod
    def _pure_stack_store_data(expr) -> bool:
        """Only arithmetic and direct stack reads; preserve calls, helpers and possible traps."""
        pending = [expr]
        seen = set()
        while pending:
            item = pending.pop()
            if id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, (Const, StackBaseOffset)):
                continue
            if isinstance(item, Load):
                if (not isinstance(item.addr, StackBaseOffset) or item.guard is not None
                        or item.alt is not None or item.tags.get("volatile", False)):
                    return False
            elif isinstance(item, Convert):
                if item.from_type != Convert.TYPE_INT or item.to_type != Convert.TYPE_INT:
                    return False
                pending.append(item.operand)
            elif isinstance(item, BinaryOp):
                if item.floating_point or item.op not in {
                    "Add", "Sub", "Mul", "And", "Or", "Xor", "Shl", "Shr", "Sar", "Rol", "Ror",
                    "CmpEQ", "CmpNE", "CmpLT", "CmpLE", "CmpGT", "CmpGE",
                }:
                    return False
                pending.extend(item.operands)
            elif isinstance(item, UnaryOp):
                if item.op not in {"Not", "LogicalNot", "BitwiseNeg", "Neg"}:
                    return False
                pending.append(item.operand)
            elif isinstance(item, ITE):
                pending.extend((item.cond, item.iftrue, item.iffalse))
            else:
                return False
        return True

    def _dead_stack_store_groups(self, rd) -> Dict[Tuple[int, int], Set[int]]:
        """Find unobservable store chains/SCCs without another RDA or copied dependency graph.

        A definition with uses is still dead when all those uses only compute
        other dead private-stack stores. Mark stores with outside uses live,
        then walk existing use-location indices backwards. Unmarked stores can
        be removed together, including cycles and long dead tails.
        """
        candidates = {}
        for old_block in self.func_graph:
            block = self.blocks.get(old_block, old_block)
            for index, stmt in enumerate(block.statements):
                region = self._static_stack_store_range(stmt)
                if (region is not None and isinstance(region[0], int) and isinstance(region[1], int)
                        and region[0] < 0 and region[0] + region[1] <= 0
                        and region[1] > 0 and not stmt.tags.get("volatile", False)
                        and self._pure_stack_store_data(stmt.data)):
                    candidates[block.addr, block.idx, index] = region
        if not candidates:
            return {}

        escape = _StackStoreEscapeCollector(getattr(self, "project", None))
        try:
            for old_block in self.func_graph:
                escape.walk(self.blocks.get(old_block, old_block))
                if escape.opaque:
                    return {}
        except RecursionError:
            # Optional DSE must not introduce failures on deeply nested input.
            return {}
        escaped = sorted(escape.addresses)
        from .stack_temp_forwarding import escaped_stack_offsets  # pylint:disable=import-outside-toplevel

        escape_blocks = [self.blocks.get(old_block, old_block) for old_block in self.func_graph]
        leaving = escaped_stack_offsets(escape_blocks, leaving_only=True,
                                        static_stores_leave=not self.allow_global_dead_ass_elim)
        if leaving:
            # what lies between two addresses that are handed to someone else may be read through the lower one
            lowest_leaving = min(leaving)
            highest_leaving = self._end_of_highest_escaped_object(escape_blocks, leaving)
            for key, (offset, size) in list(candidates.items()):
                if lowest_leaving <= offset < highest_leaving:
                    del candidates[key]
            if not candidates:
                return {}
        ranges = []
        for start, end in sorted(escape.access_ranges):
            if start == end:
                continue
            if ranges and start <= ranges[-1][1]:
                ranges[-1] = ranges[-1][0], max(end, ranges[-1][1])
            else:
                ranges.append((start, end))
        range_ends = [end for _, end in ranges]
        for key, (offset, size) in list(candidates.items()):
            first = bisect_left(escaped, offset)
            span = bisect_left(range_ends, offset + 1)
            if ((first < len(escaped) and escaped[first] < offset + size)
                    or (span < len(ranges) and ranges[span][0] < offset + size)):
                del candidates[key]
        if not candidates:
            return {}

        def stmt_key(loc):
            return loc.block_addr, loc.block_idx, loc.stmt_idx

        definitions = defaultdict(list)
        live = set()
        for definition in rd.all_definitions:
            key = stmt_key(definition.codeloc)
            if key not in candidates:
                continue
            definitions[key].append(definition)
            atom = definition.atom
            offset, size = candidates[key]
            if (definition.dummy or not isinstance(atom, atoms.MemoryLocation)
                    or not isinstance(atom.addr, atoms.SpOffset)
                    or not isinstance(atom.addr.offset, int) or not isinstance(atom.size, int) or atom.size <= 0
                    or not offset <= atom.addr.offset < atom.addr.offset + atom.size <= offset + size):
                live.add(key)

        # Store actual use locations, not reconstructed locations: context,
        # instruction address and block IDs are part of CodeLocation equality.
        locations = defaultdict(set)
        for key in candidates:
            if key not in definitions:
                live.add(key)  # Incomplete RDA information cannot justify deleting a store.
            for definition in definitions.get(key, ()):
                for use, _ in rd.all_uses.get_uses_with_expr(definition):
                    use_key = stmt_key(use)
                    if use_key not in candidates:
                        live.add(key)
                    else:
                        locations[use_key].add(use)

        pending = list(live)
        while pending:
            key = pending.pop()
            for use in locations.get(key, ()):
                for definition in rd.all_uses.get_uses_by_location(use):
                    source = stmt_key(definition.codeloc)
                    if source in candidates and source not in live:
                        live.add(source)
                        pending.append(source)

        dead = defaultdict(set)
        for addr, block_idx, index in candidates.keys() - live:
            dead[addr, block_idx].add(index)
        return dead

    #
    # Rewriting ccalls
    #

    def _rewrite_ccalls(self):
        rewriter_cls = CCALL_REWRITERS.get(self.project.arch.name, None)
        if rewriter_cls is None:
            return False

        walker = None

        class _any_update:
            """
            Dummy class for storing if any result has been updated.
            """

            v = False

        def _handle_expr(
            expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement, block
        ) -> Optional[Expression]:
            if isinstance(expr, DirtyExpression) and isinstance(expr.dirty_expr, VEXCCallExpression):
                rewriter = rewriter_cls(expr.dirty_expr, self.project.arch)
                if rewriter.result is not None:
                    _any_update.v = True
                    return rewriter.result
                else:
                    return None

            return AILBlockWalker._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)

        blocks_by_addr_and_idx = {(node.addr, node.idx): node for node in self.func_graph.nodes()}

        walker = AILBlockWalker()
        walker._handle_expr = _handle_expr

        updated = False
        for block in blocks_by_addr_and_idx.values():
            _any_update.v = False
            old_block = block.copy()
            walker.walk(block)
            if _any_update.v:
                self.blocks[old_block] = block
                updated = True

        return updated

    @staticmethod
    def _statement_has_call_exprs(stmt: Statement) -> bool:
        def _handle_callexpr(expr_idx, expr, stmt_idx, stmt, block):  # pylint:disable=unused-argument
            raise HasCallNotification()

        walker = AILBlockWalker()
        walker.expr_handlers[Call] = _handle_callexpr
        try:
            walker.walk_statement(stmt)
        except HasCallNotification:
            return True

        return False

    @staticmethod
    def _expression_has_call_exprs(expr: Expression) -> bool:
        def _handle_callexpr(expr_idx, expr, stmt_idx, stmt, block):  # pylint:disable=unused-argument
            raise HasCallNotification()

        walker = AILBlockWalker()
        walker.expr_handlers[Call] = _handle_callexpr
        try:
            walker.walk_expression(expr)
        except HasCallNotification:
            return True

        return False

    @staticmethod
    def _count_calls_in_supernodeblocks(blocks: List[Block], start: CodeLocation, end: CodeLocation) -> int:
        """
        Count the number of call statements in a list of blocks for a single super block between two given code
        locations (exclusive).
        """
        calls = 0
        started = False
        for b in blocks:
            if b.addr == start.block_addr:
                started = True
                continue
            if b.addr == end.block_addr:
                started = False
                continue

            if started:
                if b.statements and isinstance(b.statements[-1], Call):
                    calls += 1
        return calls


AnalysesHub.register_default("AILSimplifier", AILSimplifier)
