# pylint:disable=too-many-boolean-expressions
from collections import defaultdict
import logging
from typing import Optional, Union, Type, Iterable, Tuple, Set, TYPE_CHECKING, NamedTuple

from ailment.statement import Statement, Assignment, Call, Store, Jump, ConditionalJump, Return
from ailment.expression import (
    Expression,
    Tmp,
    Load,
    Const,
    Register,
    Convert,
    StackBaseOffset,
    BinaryOp,
    UnaryOp,
    ITE,
    DirtyExpression,
    VEXCCallExpression,
    Reinterpret,
    MultiStatementExpression,
)
from ailment import AILBlockWalkerBase
from angr.code_location import ExternalCodeLocation

from ...engines.light.data import SpOffset
from ...knowledge_plugins.key_definitions.constants import OP_AFTER
from ...knowledge_plugins.key_definitions import atoms
from ...analyses.propagator import PropagatorAnalysis
from ...analyses.propagator.stack_load_staleness import (
    STACK_ALIAS_HISTORY_CACHE_SIZE,
    block_stack_aliases_by_stmt,
    replacement_introduces_stale_stack_load,
    replacement_stack_aliases,
)
from ...analyses.reaching_definitions import ReachingDefinitionsAnalysis
from ...errors import SimMemoryMissingError
from .. import Analysis, register_analysis
from .peephole_optimizations import (
    BLOCK_OPTS,
    MULTI_STMT_OPTS,
    STMT_OPTS,
    EXPR_OPTS,
    PeepholeOptimizationStmtBase,
    PeepholeOptimizationExprBase,
    PeepholeOptimizationMultiStmtBase,
    PeepholeOptimizationBlockBase,
)
from .utils import peephole_optimize_exprs, peephole_optimize_stmts, peephole_optimize_multistmts

if TYPE_CHECKING:
    from angr.storage.memory_mixins.paged_memory.pages.multi_values import MultiValues
    from angr.knowledge_plugins.key_definitions.live_definitions import LiveDefinitions, Definition
    from ailment.block import Block


_l = logging.getLogger(name=__name__)


class HasCallExprWalker(AILBlockWalkerBase):
    """
    Test if an expression contains a call expression inside.
    """

    def __init__(self):
        super().__init__()
        self.has_call_expr = False

    def _handle_Call(self, stmt_idx: int, stmt: Call, block: Optional["Block"]):  # pylint:disable=unused-argument
        self.has_call_expr = True

    def _handle_CallExpr(  # pylint:disable=unused-argument
        self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        self.has_call_expr = True


class _PreTmpChainExprStats(AILBlockWalkerBase):
    def __init__(self):
        super().__init__()
        self.expr_handlers[Reinterpret] = self._handle_Reinterpret
        self.count = 0
        self.max_depth = 0
        self.registers = []
        self.has_unsafe = False

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Optional[Statement], block: Optional["Block"]
    ):
        self.count += 1
        self.max_depth = max(self.max_depth, getattr(expr, "depth", 0) or 0)
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Register(self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement, block: Optional["Block"]):
        self.registers.append((expr.reg_offset, expr.size))

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement, block: Optional["Block"]):
        self.has_unsafe = True
        return super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_UnaryOp(self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement, block: Optional["Block"]):
        self.has_unsafe = True
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_CallExpr(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement, block: Optional["Block"]):
        self.has_unsafe = True
        return super()._handle_CallExpr(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        self.has_unsafe = True
        return super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        self.has_unsafe = True
        return super()._handle_VEXCCallExpression(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_MultiStatementExpression(
        self, expr_idx: int, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        self.has_unsafe = True
        return super()._handle_MultiStatementExpression(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        return self._handle_expr(0, expr.operand, stmt_idx, stmt, block)


class _PreTmpChainUseCollector(AILBlockWalkerBase):
    def __init__(self):
        super().__init__()
        self.expr_handlers[Reinterpret] = self._handle_Reinterpret
        self.stmt_handlers[Assignment] = self._handle_Assignment
        self.stmt_handlers[Call] = self._handle_Call
        self.stmt_handlers[Store] = self._handle_Store
        self.stmt_handlers[Jump] = self._handle_Jump
        self.stmt_handlers[ConditionalJump] = self._handle_ConditionalJump
        self.stmt_handlers[Return] = self._handle_Return
        self.defs = defaultdict(list)
        self.def_stmts = {}
        self.uses = defaultdict(list)

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Optional["Block"]):
        if type(stmt.dst) is Tmp:
            self.defs[stmt.dst.tmp_idx].append(stmt_idx)
            self.def_stmts[stmt.dst.tmp_idx] = stmt
        elif isinstance(stmt.dst, Expression):
            self._handle_expr(0, stmt.dst, stmt_idx, stmt, block)

        if isinstance(stmt.src, Expression):
            self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

    def _handle_Call(self, stmt_idx: int, stmt: Call, block: Optional["Block"]):
        if isinstance(stmt.target, Expression):
            self._handle_expr(0, stmt.target, stmt_idx, stmt, block)
        if stmt.args:
            for i, arg in enumerate(stmt.args):
                self._handle_expr(i + 1, arg, stmt_idx, stmt, block)
        if type(stmt.ret_expr) is Tmp:
            self.defs[stmt.ret_expr.tmp_idx].append(stmt_idx)
        if type(stmt.fp_ret_expr) is Tmp:
            self.defs[stmt.fp_ret_expr.tmp_idx].append(stmt_idx)

    def _handle_Store(self, stmt_idx: int, stmt: Store, block: Optional["Block"]):
        if isinstance(stmt.addr, Expression):
            self._handle_expr(0, stmt.addr, stmt_idx, stmt, block)
        if isinstance(stmt.data, Expression):
            self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
        if isinstance(stmt.guard, Expression):
            self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)

    def _handle_Jump(self, stmt_idx: int, stmt: Jump, block: Optional["Block"]):
        if isinstance(stmt.target, Expression):
            self._handle_expr(0, stmt.target, stmt_idx, stmt, block)

    def _handle_ConditionalJump(self, stmt_idx: int, stmt: ConditionalJump, block: Optional["Block"]):
        self._handle_expr(0, stmt.condition, stmt_idx, stmt, block)
        if isinstance(stmt.true_target, Expression):
            self._handle_expr(1, stmt.true_target, stmt_idx, stmt, block)
        if isinstance(stmt.false_target, Expression):
            self._handle_expr(2, stmt.false_target, stmt_idx, stmt, block)

    def _handle_Return(self, stmt_idx: int, stmt: Return, block: Optional["Block"]):
        if stmt.ret_exprs:
            for i, ret_expr in enumerate(stmt.ret_exprs):
                if isinstance(ret_expr, Expression):
                    self._handle_expr(i, ret_expr, stmt_idx, stmt, block)

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement, block: Optional["Block"]):
        self.uses[expr.tmp_idx].append((stmt_idx, expr))

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement, block: Optional["Block"]
    ):
        return self._handle_expr(0, expr.operand, stmt_idx, stmt, block)


class _PreTmpChainCandidate(NamedTuple):
    tmp_idx: int
    tmp_expr: Tmp
    src: Expression
    def_idx: int
    use_idx: int


def _project_bool_attr(project, name, default):
    value = getattr(project, name, default) if project is not None else default
    if isinstance(value, str):
        return value.lower() not in {"", "0", "false", "no", "off"}
    return bool(value)


def _project_int_attr(project, name, default):
    value = getattr(project, name, default) if project is not None else default
    if value is None:
        return default
    return int(value)


def _pre_tmp_chain_enabled(block, project):
    if not _project_bool_attr(project, "enable_ail_pre_tmp_chain", False):
        return False
    min_stmts = _project_int_attr(project, "ail_pre_tmp_chain_min_stmts", 500)
    return len(block.statements) >= min_stmts


def _pre_tmp_chain_expr_stats(expr_or_stmt):
    stats = _PreTmpChainExprStats()
    if isinstance(expr_or_stmt, Expression):
        stats.walk_expression(expr_or_stmt)
    elif isinstance(expr_or_stmt, Statement):
        stats.walk_statement(expr_or_stmt)
    return stats


def _pre_tmp_chain_reg_overlap(reg0, reg1):
    off0, size0 = reg0
    off1, size1 = reg1
    if off0 is None or off1 is None or size0 is None or size1 is None:
        return True
    return max(off0, off1) < min(off0 + size0, off1 + size1)


def _pre_tmp_chain_crosses_reg_write(block, def_idx, use_idx, registers):
    if not registers:
        return False

    for stmt in block.statements[def_idx + 1 : use_idx]:
        if isinstance(stmt, Call):
            return True
        if isinstance(stmt, Assignment) and isinstance(stmt.dst, Register):
            written = (stmt.dst.reg_offset, stmt.dst.size)
            if any(_pre_tmp_chain_reg_overlap(written, reg) for reg in registers):
                return True
    return False


def _pre_tmp_chain_expr_is_safe(block, src, def_idx, use_idx, project):
    stats = _pre_tmp_chain_expr_stats(src)
    if stats.has_unsafe:
        return False
    if stats.count > _project_int_attr(project, "ail_pre_tmp_chain_expr_size_limit", 96):
        return False
    if stats.max_depth > _project_int_attr(project, "ail_pre_tmp_chain_expr_depth_limit", 18):
        return False
    return not _pre_tmp_chain_crosses_reg_write(block, def_idx, use_idx, stats.registers)


def _pre_tmp_chain_copy_expr(expr):
    return expr.copy() if hasattr(expr, "copy") else expr


def _pre_tmp_chain_replace_expr(expr, old_tmp, new_expr):
    if expr == old_tmp:
        return True, _pre_tmp_chain_copy_expr(new_expr)
    if not isinstance(expr, Expression):
        return False, expr
    if isinstance(expr, (Tmp, Register, Const, StackBaseOffset)):
        return False, expr

    if isinstance(expr, BinaryOp):
        replaced = False
        new_operands = []
        for operand in expr.operands:
            r, new_operand = _pre_tmp_chain_replace_expr(operand, old_tmp, new_expr)
            replaced |= r
            new_operands.append(new_operand)

        new_rounding_mode = expr.rounding_mode
        if isinstance(expr.rounding_mode, Expression):
            r, new_rounding_mode = _pre_tmp_chain_replace_expr(expr.rounding_mode, old_tmp, new_expr)
            replaced |= r

        if replaced:
            return True, BinaryOp(
                expr.idx,
                expr.op,
                new_operands,
                expr.signed,
                variable=getattr(expr, "variable", None),
                variable_offset=getattr(expr, "variable_offset", None),
                bits=expr.bits,
                floating_point=expr.floating_point,
                rounding_mode=new_rounding_mode,
                **expr.tags,
            )
        return False, expr

    if isinstance(expr, UnaryOp):
        return False, expr

    if isinstance(expr, Convert):
        replaced, new_operand = _pre_tmp_chain_replace_expr(expr.operand, old_tmp, new_expr)
        new_rounding_mode = expr.rounding_mode
        if isinstance(expr.rounding_mode, Expression):
            r, new_rounding_mode = _pre_tmp_chain_replace_expr(expr.rounding_mode, old_tmp, new_expr)
            replaced |= r

        if replaced:
            return True, Convert(
                expr.idx,
                expr.from_bits,
                expr.to_bits,
                expr.is_signed,
                new_operand,
                from_type=expr.from_type,
                to_type=expr.to_type,
                rounding_mode=new_rounding_mode,
                **expr.tags,
            )
        return False, expr

    if isinstance(expr, Reinterpret):
        replaced, new_operand = _pre_tmp_chain_replace_expr(expr.operand, old_tmp, new_expr)
        if replaced:
            return True, Reinterpret(
                expr.idx,
                expr.from_bits,
                expr.from_type,
                expr.to_bits,
                expr.to_type,
                new_operand,
                **expr.tags,
            )
        return False, expr

    if isinstance(expr, ITE):
        r_cond, new_cond = _pre_tmp_chain_replace_expr(expr.cond, old_tmp, new_expr)
        r_iffalse, new_iffalse = _pre_tmp_chain_replace_expr(expr.iffalse, old_tmp, new_expr)
        r_iftrue, new_iftrue = _pre_tmp_chain_replace_expr(expr.iftrue, old_tmp, new_expr)
        if r_cond or r_iffalse or r_iftrue:
            return True, ITE(
                expr.idx,
                new_cond,
                new_iffalse,
                new_iftrue,
                variable=getattr(expr, "variable", None),
                variable_offset=getattr(expr, "variable_offset", None),
                **expr.tags,
            )
        return False, expr

    return False, expr


class BlockSimplifier(Analysis):
    """
    Simplify an AIL block.
    """

    def __init__(
        self,
        block: Optional["Block"],
        func_addr: Optional[int] = None,
        remove_dead_memdefs=False,
        stack_pointer_tracker=None,
        peephole_optimizations: Optional[
            Iterable[Union[Type[PeepholeOptimizationStmtBase], Type[PeepholeOptimizationExprBase]]]
        ] = None,
        stack_arg_offsets: Optional[Set[Tuple[int, int]]] = None,
        cached_reaching_definitions=None,
        cached_propagator=None,
        ail_propagator_init_values=None,
    ):
        """
        :param block:   The AIL block to simplify. Setting it to None to skip calling self._analyze(), which is useful
                        in test cases.
        """

        self.block = block
        self.func_addr = func_addr
        self.ail_propagator_init_values=ail_propagator_init_values

        self._remove_dead_memdefs = remove_dead_memdefs
        self._stack_arg_offsets = stack_arg_offsets
        self._stack_pointer_tracker = stack_pointer_tracker

        if peephole_optimizations is None:
            self._expr_peephole_opts = [cls(self.project, self.kb, self.func_addr) for cls in EXPR_OPTS]
            self._stmt_peephole_opts = [cls(self.project, self.kb, self.func_addr) for cls in STMT_OPTS]
            self._multistmt_peephole_opts = [cls(self.project, self.kb, self.func_addr) for cls in MULTI_STMT_OPTS]
            self._block_peephole_opts = [cls(self.project, self.kb, self.func_addr) for cls in BLOCK_OPTS]
        else:
            self._expr_peephole_opts = [
                cls(self.project, self.kb, self.func_addr)
                for cls in peephole_optimizations
                if issubclass(cls, PeepholeOptimizationExprBase)
            ]
            self._stmt_peephole_opts = [
                cls(self.project, self.kb, self.func_addr)
                for cls in peephole_optimizations
                if issubclass(cls, PeepholeOptimizationStmtBase)
            ]
            self._multistmt_peephole_opts = [
                cls(self.project, self.kb, self.func_addr)
                for cls in peephole_optimizations
                if issubclass(cls, PeepholeOptimizationMultiStmtBase)
            ]
            self._block_peephole_opts = [
                cls(self.project, self.kb, self.func_addr)
                for cls in peephole_optimizations
                if issubclass(cls, PeepholeOptimizationBlockBase)
            ]

        self.result_block = None

        # cached Propagator and ReachingDefinitions results. Clear them if the block is updated
        self._propagator = cached_propagator
        self._reaching_definitions = cached_reaching_definitions

        if self.block is not None:
            self._analyze()

    def _analyze(self):
        block = self.block
        ctr = 0
        max_ctr = 30

        new_block = self._eliminate_self_assignments(block)
        if self._count_nonconstant_statements(new_block) >= 2 and self._has_propagatable_assignments(new_block):
            new_block = self._eliminate_dead_assignments(new_block)
        if new_block != block:
            self._clear_cache()
            block = new_block

        if _pre_tmp_chain_enabled(block, self.project):
            new_block = self._pre_tmp_chain_simplify(block, self.project)
            if new_block != block:
                self._clear_cache()
                block = new_block

        while True:
            ctr += 1
            # print(str(block))
            new_block = self._simplify_block_once(block)
            # print()
            # print(str(new_block))
            if new_block == block:
                break
            self._clear_cache()
            block = new_block
            if ctr >= max_ctr:
                _l.error(
                    "Simplification does not reach a fixed point after %d iterations. "
                    "Block comparison is probably incorrect.",
                    max_ctr,
                )
                break

        self.result_block = block

    def _compute_propagation(self, block):
        if self._propagator is None:
            self._propagator = self.project.analyses[PropagatorAnalysis].prep()(
                block=block,
                func_addr=self.func_addr,
                stack_pointer_tracker=self._stack_pointer_tracker,
                reaching_definitions=self._compute_reaching_definitions(block),
                ail_propagator_init_values=self.ail_propagator_init_values,
            )
        return self._propagator

    def _compute_reaching_definitions(self, block):
        def observe_callback(ob_type, addr=None, op_type=None, **kwargs) -> bool:  # pylint:disable=unused-argument
            return ob_type == "node" and addr == block.addr and op_type == OP_AFTER

        if self._reaching_definitions is None:
            self._reaching_definitions = (
                self.project.analyses[ReachingDefinitionsAnalysis]
                .prep()(
                    subject=block,
                    track_tmps=True,
                    stack_pointer_tracker=self._stack_pointer_tracker,
                    observe_all=False,
                    observe_callback=observe_callback,
                    func_addr=self.func_addr,
                )
                .model
            )
        return self._reaching_definitions

    def _clear_cache(self):
        self._reaching_definitions = None
        self._propagator = None

    @staticmethod
    def _has_propagatable_assignments(block) -> bool:
        return any(isinstance(stmt, (Assignment, Store)) for stmt in block.statements)

    @staticmethod
    def _count_nonconstant_statements(block) -> int:
        return sum(1 for stmt in block.statements if not (isinstance(stmt, Jump) and isinstance(stmt.target, Const)))

    def _simplify_block_once(self, block):
        block = self._peephole_optimize(block)

        if _pre_tmp_chain_enabled(block, self.project):
            new_block = self._pre_tmp_chain_simplify(block, self.project)
            if new_block != block:
                self._clear_cache()
                block = new_block

        nonconstant_stmts = self._count_nonconstant_statements(block)
        has_propagatable_assignments = self._has_propagatable_assignments(block)

        # propagator
        if nonconstant_stmts >= 2 and has_propagatable_assignments:
            propagator = self._compute_propagation(block)
            prop_state = list(propagator.model.states.values())[0]
            replacements = prop_state._replacements
            if replacements:
                _, new_block = self._replace_and_build(block, replacements, replace_registers=True, project=self.project)
                new_block = self._eliminate_self_assignments(new_block)
                self._clear_cache()
            else:
                new_block = block
        else:
            # Skipped calling Propagator
            new_block = block

        if nonconstant_stmts >= 2 and has_propagatable_assignments:
            new_block = self._eliminate_dead_assignments(new_block)

        new_block = self._peephole_optimize(new_block)
        return new_block

    @staticmethod
    def _replace_tmp_chain_use(stmt, old_tmp, new_expr):
        if isinstance(stmt, Assignment):
            if not isinstance(stmt.src, Expression):
                return False, stmt
            replaced, new_src = _pre_tmp_chain_replace_expr(stmt.src, old_tmp, new_expr)
            if replaced:
                return True, Assignment(stmt.idx, stmt.dst, new_src, **stmt.tags)
            return False, stmt

        if isinstance(stmt, Store):
            replaced = False
            new_data = stmt.data
            if isinstance(stmt.data, Expression):
                r, new_data = _pre_tmp_chain_replace_expr(stmt.data, old_tmp, new_expr)
                replaced |= r
            new_guard = stmt.guard
            if isinstance(stmt.guard, Expression):
                r, new_guard = _pre_tmp_chain_replace_expr(stmt.guard, old_tmp, new_expr)
                replaced |= r

            if replaced:
                return True, Store(
                    stmt.idx,
                    stmt.addr,
                    new_data,
                    stmt.size,
                    stmt.endness,
                    guard=new_guard,
                    variable=stmt.variable,
                    offset=getattr(stmt, "offset", None),
                    **stmt.tags,
                )
            return False, stmt

        if isinstance(stmt, ConditionalJump):
            replaced, new_condition = _pre_tmp_chain_replace_expr(stmt.condition, old_tmp, new_expr)

            if replaced:
                return True, ConditionalJump(
                    stmt.idx,
                    new_condition,
                    stmt.true_target,
                    stmt.false_target,
                    true_target_idx=stmt.true_target_idx,
                    false_target_idx=stmt.false_target_idx,
                    **stmt.tags,
                )
            return False, stmt

        if isinstance(stmt, Call):
            replaced = False
            new_args = stmt.args
            if stmt.args:
                new_args = []
                for arg in stmt.args:
                    r, new_arg = _pre_tmp_chain_replace_expr(arg, old_tmp, new_expr)
                    replaced |= r
                    new_args.append(new_arg)

            if replaced:
                return True, Call(
                    stmt.idx,
                    stmt.target,
                    calling_convention=stmt.calling_convention,
                    prototype=stmt.prototype,
                    args=new_args,
                    ret_expr=stmt.ret_expr,
                    fp_ret_expr=stmt.fp_ret_expr,
                    **stmt.tags,
                )
            return False, stmt

        if isinstance(stmt, Return):
            if not stmt.ret_exprs:
                return False, stmt

            replaced = False
            new_ret_exprs = []
            for ret_expr in stmt.ret_exprs:
                r, new_ret_expr = _pre_tmp_chain_replace_expr(ret_expr, old_tmp, new_expr)
                replaced |= r
                new_ret_exprs.append(new_ret_expr)

            if replaced:
                return True, Return(stmt.idx, new_ret_exprs, **stmt.tags)
            return False, stmt

        return False, stmt

    @staticmethod
    def _pre_tmp_chain_simplify_once(block, project):
        collector = _PreTmpChainUseCollector()
        collector.walk(block)

        candidates = []
        for tmp_idx, def_indices in collector.defs.items():
            if len(def_indices) != 1:
                continue

            uses = collector.uses.get(tmp_idx)
            if not uses or len(uses) != 1:
                continue

            def_idx = def_indices[0]
            use_idx, tmp_expr = uses[0]
            if def_idx >= use_idx:
                continue

            def_stmt = collector.def_stmts.get(tmp_idx)
            if not isinstance(def_stmt, Assignment) or type(def_stmt.dst) is not Tmp:
                continue
            if not isinstance(def_stmt.src, Expression):
                continue
            if not _pre_tmp_chain_expr_is_safe(block, def_stmt.src, def_idx, use_idx, project):
                continue

            candidates.append(_PreTmpChainCandidate(tmp_idx, tmp_expr, def_stmt.src, def_idx, use_idx))

        if not candidates:
            return block, 0

        # Avoid removing both a tmp definition and the statement that consumes it in the same pass.
        candidate_def_indices = {candidate.def_idx for candidate in candidates}
        candidates = [candidate for candidate in candidates if candidate.use_idx not in candidate_def_indices]
        if not candidates:
            return block, 0

        stmt_size_limit = _project_int_attr(project, "ail_pre_tmp_chain_stmt_size_limit", 192)
        stmt_depth_limit = _project_int_attr(project, "ail_pre_tmp_chain_expr_depth_limit", 18)
        new_statements = block.statements[::]
        removed_stmt_indices = set()

        for candidate in sorted(candidates, key=lambda candidate: (candidate.use_idx, candidate.def_idx)):
            if candidate.def_idx in removed_stmt_indices or candidate.use_idx in removed_stmt_indices:
                continue

            stmt = new_statements[candidate.use_idx]
            replaced, new_stmt = BlockSimplifier._replace_tmp_chain_use(stmt, candidate.tmp_expr, candidate.src)
            if not replaced:
                continue

            new_stmt_stats = _pre_tmp_chain_expr_stats(new_stmt)
            if new_stmt_stats.count > stmt_size_limit or new_stmt_stats.max_depth > stmt_depth_limit:
                continue

            new_statements[candidate.use_idx] = new_stmt
            removed_stmt_indices.add(candidate.def_idx)

        if not removed_stmt_indices:
            return block, 0

        new_block = block.copy(
            statements=[stmt for idx, stmt in enumerate(new_statements) if idx not in removed_stmt_indices]
        )
        return new_block, len(removed_stmt_indices)

    @staticmethod
    def _pre_tmp_chain_simplify(block, project):
        max_iters = _project_int_attr(project, "ail_pre_tmp_chain_max_iters", 25)

        for _ in range(max_iters):
            new_block, removed = BlockSimplifier._pre_tmp_chain_simplify_once(block, project)
            if not removed:
                break
            block = new_block

        return block

    @staticmethod
    def _replace_and_build(
        block,
        replacements,
        replace_assignment_dsts: bool = False,
        replace_loads: bool = False,
        gp: Optional[int] = None,
        replace_registers: bool = True,
        project=None,
    ) -> Tuple[bool, "Block"]:
        new_statements = block.statements[::]
        replaced = False

        stmts_to_remove = set()
        stale_stack_aliases_cache = {}
        stale_stack_cache_enabled = _project_bool_attr(project, "enable_stale_stack_alias_cache", True)
        stale_stack_max_depth = _project_int_attr(project, "block_stale_stack_max_depth", 64)
        stale_stack_max_expr_depth = _project_int_attr(project, "block_stale_stack_max_expr_depth", -1)
        stale_stack_max_expr_nodes = _project_int_attr(project, "block_stale_stack_max_expr_nodes", -1)
        for codeloc, repls in replacements.items():
            stack_aliases = replacement_stack_aliases(repls)
            aliases_by_stmt = None
            for old, new in repls.items():
                stmt_to_remove = None
                if isinstance(new, dict):
                    stmt_to_remove = new["stmt_to_remove"]
                    new = new["expr"]

                stmt = new_statements[codeloc.stmt_idx]
                if (
                    not replace_loads
                    and isinstance(old, Load)
                    and not isinstance(stmt, Call)
                    and not (gp is not None and isinstance(new, Const) and new.value == gp)
                ):
                    # skip memory-based replacement for non-Call and non-gp-loading statements
                    continue
                if stmt == old:
                    # replace this statement
                    r = True
                    new_stmt = new
                else:
                    # replace the expressions involved in this statement

                    if not replace_registers and isinstance(old, Register):
                        # don't replace
                        r = False
                        new_stmt = None
                    elif isinstance(stmt, Call) and isinstance(new, Call) and old == stmt.ret_expr:
                        # special case: do not replace the ret_expr of a call statement to another call statement
                        r = False
                        new_stmt = None
                    elif isinstance(stmt, Assignment) and not replace_assignment_dsts:
                        # special case: do not replace the dst
                        new_stmt = None
                        if stmt.src == old:
                            r = True
                            new_src = new.copy()
                        else:
                            r, new_src = stmt.src.replace(old, new)
                        if r:
                            new_stmt = Assignment(stmt.idx, stmt.dst, new_src, **stmt.tags)
                    else:
                        r, new_stmt = stmt.replace(old, new)

                if r:
                    # Fixed addresses require no stale-load history. Build histories only for replacements that
                    # actually need the check, after the other replacement filters have accepted the candidate.
                    if stale_stack_cache_enabled and aliases_by_stmt is None and not isinstance(new, StackBaseOffset):
                        aliases_key = tuple(sorted(stack_aliases.items(), key=lambda item: repr(item[0])))
                        aliases_by_stmt = stale_stack_aliases_cache.pop(aliases_key, None)
                        if aliases_by_stmt is None:
                            aliases_by_stmt = block_stack_aliases_by_stmt(block, initial_aliases=stack_aliases)
                        stale_stack_aliases_cache[aliases_key] = aliases_by_stmt
                        if len(stale_stack_aliases_cache) > STACK_ALIAS_HISTORY_CACHE_SIZE:
                            del stale_stack_aliases_cache[next(iter(stale_stack_aliases_cache))]
                    if replacement_introduces_stale_stack_load(
                        block,
                        codeloc,
                        stmt,
                        new_stmt,
                        old,
                        new,
                        initial_aliases=stack_aliases,
                        max_depth=stale_stack_max_depth,
                        max_expr_depth=stale_stack_max_expr_depth,
                        max_expr_nodes=stale_stack_max_expr_nodes,
                        aliases_by_stmt=aliases_by_stmt,
                    ):
                        continue
                    replaced = True
                    new_statements[codeloc.stmt_idx] = new_stmt
                    if stmt_to_remove is not None:
                        stmts_to_remove.add(stmt_to_remove)

        if not replaced:
            return False, block

        if stmts_to_remove:
            stmt_ids_to_remove = {a.stmt_idx for a in stmts_to_remove}
            all_stmts = {idx: stmt for idx, stmt in enumerate(new_statements) if idx not in stmt_ids_to_remove}
            filtered_stmts = sorted(all_stmts.items(), key=lambda x: x[0])
            new_statements = [stmt for _, stmt in filtered_stmts]

        new_block = block.copy()
        new_block.statements = new_statements
        return True, new_block

    @staticmethod
    def _eliminate_self_assignments(block):
        new_statements = []

        for stmt in block.statements:
            if type(stmt) is Assignment:
                if stmt.dst.likes(stmt.src):
                    continue
                if (
                    isinstance(stmt.dst, Register)
                    and isinstance(stmt.src, Convert)
                    and isinstance(stmt.src.operand, Register)
                ):
                    if (
                        stmt.dst.size == stmt.src.size
                        and stmt.dst.reg_offset == stmt.src.operand.reg_offset
                        and not stmt.src.is_signed
                    ):
                        # ignore statements like edi = convert(rdi, 32)
                        continue
            elif (
                    isinstance(stmt, Store) and isinstance(stmt.data, Load) and isinstance(stmt.addr, Const)
                    and isinstance(stmt.data.addr, Const) and stmt.addr.value == stmt.data.addr.value
                    and stmt.data.size == stmt.size
            ):
                # store load from const addr
                if stmt.guard:
                    import ipdb;ipdb.set_trace()
                continue
            elif (
                    isinstance(stmt, Store) and isinstance(stmt.data, Load) and stmt.addr.likes(stmt.data.addr)
                    and stmt.data.size == stmt.size
            ):
                if stmt.guard:
                    import ipdb;ipdb.set_trace()

                continue

            new_statements.append(stmt)

        new_block = block.copy(statements=new_statements)
        return new_block

    def _eliminate_dead_assignments(self, block):
        from .ail_simplifier import AILSimplifier
        new_statements = []
        if not block.statements:
            return block

        rd = self._compute_reaching_definitions(block)
        live_defs: "LiveDefinitions" = rd.observed_results[("node", block.addr, OP_AFTER)]

        # Find dead assignments
        dead_defs_stmt_idx = set()
        all_defs: Iterable["Definition"] = rd.all_definitions
        mask = (1 << self.project.arch.bits) - 1
        stackarg_offsets = (
            {(tpl[1] & mask) for tpl in self._stack_arg_offsets} if self._stack_arg_offsets is not None else None
        )
        for d in all_defs:
            if isinstance(d.codeloc, ExternalCodeLocation) or d.dummy:
                continue
            if isinstance(d.atom, atoms.MemoryLocation):
                if not self._remove_dead_memdefs:
                    # we always remove definitions for stack arguments
                    if stackarg_offsets is not None and isinstance(d.atom.addr, atoms.SpOffset):
                        if (d.atom.addr.offset & mask) not in stackarg_offsets:
                            continue
                    else:
                        continue

            if isinstance(d.atom, atoms.Tmp):
                uses = live_defs.tmp_uses[d.atom.tmp_idx]
                if not uses:
                    dead_defs_stmt_idx.add(d.codeloc.stmt_idx)
            else:
                uses = rd.all_uses.get_uses(d)
                if not uses:
                    # it's entirely possible that at the end of the block, a register definition is not used.
                    # however, it might be used in future blocks.
                    # so we only remove a definition if the definition is not alive anymore at the end of the block
                    defs_ = set()
                    if isinstance(d.atom, atoms.Register):
                        try:
                            vs: "MultiValues" = live_defs.registers.load(d.atom.reg_offset, size=d.atom.size)
                        except SimMemoryMissingError:
                            vs = None
                    elif isinstance(d.atom, atoms.MemoryLocation) and isinstance(d.atom.addr, SpOffset):
                        stack_addr = live_defs.stack_offset_to_stack_addr(d.atom.addr.offset)
                        try:
                            vs: "MultiValues" = live_defs.stack.load(
                                stack_addr, size=d.atom.size, endness=d.atom.endness
                            )
                        except SimMemoryMissingError:
                            vs = None
                    else:
                        continue
                    if vs is not None:
                        for values in vs.values():
                            for value in values:
                                defs_.update(live_defs.extract_defs(value))

                    if d not in defs_:
                        dead_defs_stmt_idx.add(d.codeloc.stmt_idx)

        used_tmps = set()
        # micro optimization: if all statements that use a tmp are going to be removed, we remove this tmp as well
        for tmp, used_locs in live_defs.tmp_uses.items():
            used_at = {loc.stmt_idx for loc in used_locs}
            # if used_at.issubset(dead_defs_stmt_idx):
            #     continue
            used_tmps.add(tmp)

        # Remove dead assignments
        for idx, stmt in enumerate(block.statements):
            if type(stmt) is Assignment:
                # tmps can't execute new code
                if type(stmt.dst) is Tmp:
                    if stmt.dst.tmp_idx not in used_tmps:
                        continue

                # is it a dead virgin?
                if idx in dead_defs_stmt_idx:
                    # does .src involve any Call expressions? if so, we cannot remove it
                    walker = HasCallExprWalker()
                    walker.walk_expression(stmt.src)
                    if not walker.has_call_expr:
                        continue

                    if stmt.src == stmt.dst:
                        continue

            new_statements.append(stmt)

        new_block = block.copy(statements=new_statements)
        return new_block

    #
    # Peephole optimization
    #

    def _peephole_optimize(self, block):
        # expressions are updated in place
        peephole_optimize_exprs(block, self._expr_peephole_opts)

        # run statement-level optimizations
        statements, stmts_updated = peephole_optimize_stmts(block, self._stmt_peephole_opts)

        if stmts_updated:
            new_block = block.copy(statements=statements)
        else:
            new_block = block

        statements, multi_stmts_updated = peephole_optimize_multistmts(new_block, self._multistmt_peephole_opts)

        if multi_stmts_updated:
            new_block = new_block.copy(statements=statements)

        # block-level optimizations may insert or remove statements
        for opt in self._block_peephole_opts:
            r = opt.optimize(new_block)
            if r is not None:
                new_block = r
        return new_block


register_analysis(BlockSimplifier, "AILBlockSimplifier")
