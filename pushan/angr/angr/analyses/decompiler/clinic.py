import copy
from collections import defaultdict, namedtuple
import logging
from typing import Dict, List, Tuple, Set, Optional, Iterable, Union, Type, Any, NamedTuple, TYPE_CHECKING

import ipdb
import networkx

import ailment
from ailment import statement as Stmt
from ailment import expression as Expr
from ailment import AILBlockWalker
from ...code_location import CodeLocation, ExternalCodeLocation

from ...knowledge_base import KnowledgeBase
from ...knowledge_plugins.functions import Function
from ...codenode import BlockNode
from ...knowledge_plugins.key_definitions import atoms
from ...utils import timethis
from ...calling_conventions import SimRegArg, SimStackArg, SimStructArg, SimFunctionArgument
from ...sim_type import (
    SimTypeChar,
    SimTypeInt,
    SimTypeLongLong,
    SimTypeShort,
    SimTypeFunction,
    SimTypeBottom,
    SimTypeFloat,
    SimTypePointer,
)
from ...sim_variable import SimVariable, SimStackVariable, SimRegisterVariable, SimMemoryVariable
from ...knowledge_plugins.key_definitions.constants import OP_BEFORE, OP_AFTER
from ...procedures.stubs.UnresolvableCallTarget import UnresolvableCallTarget
from ...procedures.stubs.UnresolvableJumpTarget import UnresolvableJumpTarget
from .. import Analysis, register_analysis
from ..cfg.cfg_base import CFGBase
from ..reaching_definitions import ReachingDefinitionsAnalysis
from .ailgraph_walker import AILGraphWalker, RemoveNodeNotice
from .optimization_passes import get_default_optimization_passes, OptimizationPassStage, RegisterSaveAreaSimplifier
from .peephole_optimizations import PeepholeOptimizationStmtBase, PeepholeOptimizationExprBase
from .block_entry_sp import recover_block_entry_sp, entry_sp_init_values
from .rep_string_loops import convert_rep_loops, absorb_peeled_iterations
from .stack_cookie import remove_cookie_checks
from .static_slot_promotion import promote_static_slots
if TYPE_CHECKING:
    from angr.knowledge_plugins.cfg import CFGModel
    from .decompilation_cache import DecompilationCache
    from .peephole_optimizations import PeepholeOptimizationStmtBase, PeepholeOptimizationExprBase

l = logging.getLogger(name=__name__)


BlockCache = namedtuple("BlockCache", ("rd", "prop"))

class ThemidaCondSimplify2(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "Themida flag check simplifications"
    expr_classes = (ailment.expression.BinaryOp,)  # all expressions are allowed

    def optimize(self, expr , **kwargs):
        if (
                isinstance(expr.operands[0], ailment.expression.DirtyExpression)
                and expr.operands[0].dirty_expr.cee_name == "amd64g_calculate_rflags_all"
        ):
            # make sure the left arg is calculate_eflags_all
            if expr.op == "Or" and isinstance(expr.operands[1], ailment.expression.Const):
                if (expr.operands[1].value & 0x40) >> 6 == 0:
                    # the 6th bit needs to be zero for the const operand, if checking zero bit in calc_cond
                    return expr.operands[0]
            elif (
                    expr.op == "Or" and isinstance(expr.operands[1], ailment.expression.BinaryOp) and expr.operands[1].op == "And"
                    and isinstance(expr.operands[1].operands[1], ailment.expression.Const)
            ):
                if (expr.operands[1].operands[1].value & 0x40) >> 6 == 0:
                    return expr.operands[0]

            elif expr.op == "And" and isinstance(expr.operands[1], ailment.expression.Const):
                if (expr.operands[1].value & 0x40) >> 6 == 1:
                    # the 6th bit needs to be one for the const operand, if checking zero bit in calc_cond
                    return expr.operands[0]
        return None

class Clinic(Analysis):
    """
    A Clinic deals with AILments.
    """

    def __init__(
        self,
        func,
        remove_dead_memdefs=True,
        exception_edges=False,
        sp_tracker_track_memory=True,
        fold_callexprs_into_conditions=False,
        insert_labels=True,
        optimization_passes=None,
        cfg=None,
        peephole_optimizations: Optional[
            Iterable[Union[Type["PeepholeOptimizationStmtBase"], Type["PeepholeOptimizationExprBase"]]]
        ] = None,  # pylint:disable=line-too-long
        must_struct: Optional[Set[str]] = None,
        variable_kb=None,
        reset_variable_names=False,
        rewrite_ites_to_diamonds=False,
        cache: Optional["DecompilationCache"] = None,
        calls_as_rets={},
        allow_global_dead_ass_elim=False,
        ail_propagator_init_values=None
    ):
        if not func.normalized:
            raise ValueError("Decompilation must work on normalized function graphs.")

        self.function = func
        self.calls_as_rets = calls_as_rets
        self.allow_global_dead_ass_elim=allow_global_dead_ass_elim
        self.ail_propagator_init_values=ail_propagator_init_values
        # (block addr, block idx) -> stack pointer offset at block entry, for blocks whose entry stack pointer the
        # stack pointer tracker could not determine. see block_entry_sp.py
        self._block_entry_sp: Dict[Tuple[int, Optional[int]], int] = {}

        self.graph = None
        self.cc_graph: Optional[networkx.DiGraph] = None
        self.arg_list = None
        self.variable_kb = variable_kb
        self.externs: Set[SimMemoryVariable] = set()

        self._func_graph: Optional[networkx.DiGraph] = None
        self._ail_manager = None
        self._blocks_by_addr_and_size = {}

        self._fold_callexprs_into_conditions = fold_callexprs_into_conditions
        self._insert_labels = insert_labels
        self._remove_dead_memdefs = remove_dead_memdefs
        self._exception_edges = exception_edges
        self._sp_tracker_track_memory = sp_tracker_track_memory
        self._cfg: Optional["CFGModel"] = cfg
        self.peephole_optimizations = peephole_optimizations
        self._must_struct = must_struct
        self._reset_variable_names = reset_variable_names
        self._rewrite_ites_to_diamonds = rewrite_ites_to_diamonds
        self.reaching_definitions: Optional[ReachingDefinitionsAnalysis] = None
        self._cache = cache

        self._register_save_areas_removed: bool = True

        self._new_block_addrs = set()

        # sanity checks
        if not self.kb.functions:
            l.warning("No function is available in kb.functions. It will lead to a suboptimal conversion result.")

        if optimization_passes is not None:
            self._optimization_passes = optimization_passes
        else:
            self._optimization_passes = get_default_optimization_passes(self.project.arch, self.project.simos.name)
            l.debug("Get %d optimization passes for the current binary.", len(self._optimization_passes))

        self._analyze()

    #
    # Public methods
    #

    def block(self, addr, size):
        """
        Get the converted block at the given specific address with the given size.

        :param int addr:
        :param int size:
        :return:
        """

        try:
            return self._blocks_by_addr_and_size[(addr, size)]
        except KeyError:
            return None

    def dbg_repr(self):
        """

        :return:
        """

        s = ""

        for block in sorted(self.graph.nodes(), key=lambda x: x.addr):
            s += str(block) + "\n\n"

        return s

    #
    # Private methods
    #

    def _analyze(self):
        is_pcode_arch = ":" in self.project.arch.name

        # Set up the function graph according to configurations
        self._update_progress(0.0, text="Setting up function graph")
        self._set_function_graph()

        # Remove alignment blocks
        # self._update_progress(5.0, text="Removing alignment blocks")
        # self._remove_alignment_blocks()

        # if the graph is empty, don't continue
        if not self._func_graph:
            return

        # Make sure calling conventions of all functions that the current function calls have been recovered
        if not is_pcode_arch:
            self._update_progress(10.0, text="Recovering calling conventions")
            self._recover_calling_conventions()

        # initialize the AIL conversion manager
        self._ail_manager = ailment.Manager(arch=self.project.arch)

        # Track stack pointers
        self._update_progress(15.0, text="Tracking stack pointers")
        spt = self._track_stack_pointers()

        # Convert VEX blocks to AIL blocks and then simplify them

        self._update_progress(20.0, text="Converting VEX to AIL")
        self._convert_all()

        ail_graph = self._make_ailgraph()
        if self._rewrite_ites_to_diamonds:
            self._rewrite_ite_expressions(ail_graph)
        self._remove_redundant_jump_blocks(ail_graph)
        if self._insert_labels:
            self._insert_block_labels(ail_graph)

        # Run simplification passes
        self._update_progress(22.0, text="Optimizing fresh ailment graph")
        ail_graph = self._run_simplification_passes(ail_graph, OptimizationPassStage.AFTER_AIL_GRAPH_CREATION)

        # Fix "fake" indirect jumps and calls
        self._update_progress(25.0, text="Analyzing simple indirect jumps")
        ail_graph = self._replace_single_target_indirect_transitions(ail_graph)

        # Fix tail calls
        self._update_progress(28.0, text="Analyzing tail calls")
        ail_graph = self._replace_tail_jumps_with_calls(ail_graph)

        if is_pcode_arch:
            self._update_progress(29.0, text="Recovering calling conventions (AIL mode)")
            self._recover_calling_conventions(func_graph=ail_graph)

        # Make returns
        self._update_progress(30.0, text="Making return sites")
        if self.function.prototype is None or not isinstance(self.function.prototype.returnty, SimTypeBottom):
            ail_graph = self._make_returns(ail_graph)

        # the stack cookie check in front of every ret is not part of what the function does.  it goes before
        # anything is simplified: as lifted, the call says it returns in eax, and the ``xor eax, eax`` of a
        # ``return 0`` in front of it would be removed as dead
        try:
            remove_cookie_checks(ail_graph, self.kb.functions, self.project)
        except Exception:  # pylint:disable=broad-except
            l.warning("Removing stack cookie checks failed; continuing without it.", exc_info=True)

        # full-function constant-only propagation
        self._update_progress(33.0, text="Constant propagation")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=False,
            only_consts=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            max_iterations=1,
        )

        # block-level simplification starts every block at stack_base+0 unless the stack pointer tracker knows
        # better. where the tracker is blind, derive the entry stack pointer from a function-level propagation.
        self._recover_block_entry_sp(ail_graph, spt)

        # cached block-level reaching definition analysis results and propagator results
        block_simplification_cache: Optional[Dict[ailment.Block, NamedTuple]] = {}

        # Simplify blocks
        # we never remove dead memory definitions before making callsites. otherwise stack arguments may go missing
        # before they are recognized as stack arguments.
        self._update_progress(35.0, text="Simplifying blocks 1")
        ail_graph = self._simplify_blocks(
            ail_graph, stack_pointer_tracker=spt, remove_dead_memdefs=False, cache=block_simplification_cache
        )

        # Run simplification passes
        self._update_progress(40.0, text="Running simplifications 1")
        ail_graph = self._run_simplification_passes(
            ail_graph, stage=OptimizationPassStage.AFTER_SINGLE_BLOCK_SIMPLIFICATION
        )

        # Simplify the entire function for the first time
        self._update_progress(45.0, text="Simplifying function 1")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=False,
            unify_variables=False,
            narrow_expressions=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        # Run simplification passes again. there might be more chances for peephole optimizations after function-level
        # simplification
        self._update_progress(48.0, text="Simplifying blocks 2")
        ail_graph = self._simplify_blocks(
            ail_graph, stack_pointer_tracker=spt, remove_dead_memdefs=False, cache=block_simplification_cache
        )

        # clear _blocks_by_addr_and_size so no one can use it again
        # TODO: Totally remove this dict
        self._blocks_by_addr_and_size = None

        # Make call-sites
        self._update_progress(50.0, text="Making callsites")
        _, stackarg_offsets = self._make_callsites(ail_graph, stack_pointer_tracker=spt)

        # (again, for a check that only has a name now that call sites are made)
        try:
            remove_cookie_checks(ail_graph, self.kb.functions, self.project)
        except Exception:  # pylint:disable=broad-except
            l.warning("Removing stack cookie checks failed; continuing without it.", exc_info=True)

        # rep movs / rep stos are lifted to blocks that loop on themselves; as calls they keep their meaning
        try:
            convert_rep_loops(ail_graph, self.project)
        except Exception:  # pylint:disable=broad-except
            l.warning("Converting rep-prefixed string loops failed; continuing without it.", exc_info=True)

        # a VM that keeps its registers at static addresses (Themida): where the function's stores to static
        # addresses are its own business, the slots it writes before it reads them are its variables, and as
        # stack slots their values reach the blocks that use them.  from here on (call sites exist, so what a
        # call is given is visible) every function-level simplification starts with a look for such slots:
        # the junk that mentions their addresses goes away round by round.
        self._static_slots_promotable = self.allow_global_dead_ass_elim and getattr(
            self.project, "ail_promote_static_slots", True
        )

        # Run simplification passes
        self._update_progress(65.0, text="Running simplifications 2")
        ail_graph = self._run_simplification_passes(ail_graph, stage=OptimizationPassStage.AFTER_MAKING_CALLSITES)

        # Simplify the entire function for the second time
        self._update_progress(55.0, text="Simplifying function 2")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            narrow_expressions=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        ail_graph = self._run_simplification_passes(
            ail_graph, stage=OptimizationPassStage.AFTER_GLOBAL_FUNCTION_SIMPLIFICATION
        )

        # After global optimization, there might be more chances for peephole optimizations.
        # Simplify blocks for the second time
        self._update_progress(60.0, text="Simplifying blocks 3")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self._run_simplification_passes(ail_graph, stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION)

        # Simplify the entire function for the third time
        self._update_progress(70.0, text="Simplifying function 3")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            narrow_expressions=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(72.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        # Make function arguments
        self._update_progress(75.0, text="Making argument list")
        arg_list = self._make_argument_list()


        self._update_progress(65.0, text="Simplifying function 3")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        self._update_progress(65.0, text="Simplifying function 3")
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.remove_all_empty_nodes(ail_graph)
        #ail_graph = self.remove_empty_nodes(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self._run_simplification_passes(ail_graph, stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        # jump_addr_to_load_addr_map = {}
        # # rearranging so that we can easily use the dict by the jump dst addresses
        # for mba_addr , jump_addr_map in self.project.load_addr_mba_to_jump_addr_mapping.items():
        #     jump_addr_to_load_addr_map[jump_addr_map[0][1]] = jump_addr_map[0][2]
        #     jump_addr_to_load_addr_map[jump_addr_map[1][1]] = jump_addr_map[1][2]
        #
        # ail_graph = self.simplify_vm_protect_mba_branching_condition(ail_graph, jump_addr_to_load_addr_map)

        # This is specifically for Themida and is experimental
        #ail_graph = self._remove_global_self_used_store(ail_graph)
        ail_graph = self._remove_cyclic_def_use(ail_graph)


        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )


        ail_graph = self.remove_same_branches(ail_graph)


        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.calculate_flags_simplifier(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        # ail_graph = self.themida_cond_simplification(ail_graph)
        #
        # self._simplify_function(
        #     ail_graph,
        #     remove_dead_memdefs=self._remove_dead_memdefs,
        #     stack_arg_offsets=stackarg_offsets,
        #     unify_variables=True,
        #     fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        # )
        # self._update_progress(68.0, text="Simplifying blocks 4")
        # ail_graph = self._simplify_blocks(
        #     ail_graph,
        #     remove_dead_memdefs=self._remove_dead_memdefs,
        #     stack_pointer_tracker=spt,
        #     cache=block_simplification_cache,
        # )

        ail_graph = self._remove_cyclic_def_use(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.remove_all_empty_nodes(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.consecutive_store_load_across_blocks(ail_graph)


        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        self.separate_overlapping_blocks(ail_graph)
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.move_common_suffix_to_next_node(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.conseq_xor_simplification(ail_graph)
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )
        ail_graph = self._remove_cyclic_def_use(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        self.remove_redundant_conditional_check(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.remove_all_empty_nodes(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )


        for i in range(3):
            ail_graph = self.and_multiple_conditions(ail_graph)
            self._simplify_function(
                ail_graph,
                remove_dead_memdefs=self._remove_dead_memdefs,
                stack_arg_offsets=stackarg_offsets,
                unify_variables=True,
                fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
            )
            self._update_progress(68.0, text="Simplifying blocks 4")
            ail_graph = self._simplify_blocks(
                ail_graph,
                remove_dead_memdefs=self._remove_dead_memdefs,
                stack_pointer_tracker=spt,
                cache=block_simplification_cache,
            )

        self.remove_redundant_conditional_check(ail_graph)

        ail_graph = self._run_simplification_passes(ail_graph, stage=OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION)



        # ail_graph =self.tmp_peephole_optimizations(ail_graph)
        #
        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self._remove_cyclic_def_use(ail_graph)

        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )
        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        ail_graph = self.remove_same_branches(ail_graph)


        self._simplify_function(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_arg_offsets=stackarg_offsets,
            unify_variables=True,
            fold_callexprs_into_conditions=self._fold_callexprs_into_conditions,
        )

        self._update_progress(68.0, text="Simplifying blocks 4")
        ail_graph = self._simplify_blocks(
            ail_graph,
            remove_dead_memdefs=self._remove_dead_memdefs,
            stack_pointer_tracker=spt,
            cache=block_simplification_cache,
        )

        from .ail_simplifier import AILSimplifier

        if AILSimplifier.remove_redundant_successor_assignments_from_graph(ail_graph):
            self._remove_redundant_jump_blocks(ail_graph)

        # a store that did the first iteration of a rep movs / rep stos goes back into the call (before
        # variables are recovered: the call's destination becomes the start of the array)
        try:
            absorb_peeled_iterations(ail_graph, self.project)
        except Exception:  # pylint:disable=broad-except
            l.warning("Absorbing peeled rep iterations failed; continuing without it.", exc_info=True)

        # Recover variables on AIL blocks
        self._update_progress(80.0, text="Recovering variables")
        variable_kb = self._recover_and_link_variables(ail_graph, arg_list)

        # Make function prototype
        self._update_progress(90.0, text="Making function prototype")
        self._make_function_prototype(arg_list, variable_kb)

        # Run simplification passes
        self._update_progress(95.0, text="Running simplifications 4")
        ail_graph = self._run_simplification_passes(
            ail_graph, stage=OptimizationPassStage.AFTER_VARIABLE_RECOVERY, variable_kb=variable_kb
        )

        if AILSimplifier.remove_redundant_successor_assignments_from_graph(ail_graph):
            self._remove_redundant_jump_blocks(ail_graph)

        # remove empty nodes from the graph
        ail_graph = self.remove_empty_nodes(ail_graph)

        self.graph = ail_graph
        self.arg_list = arg_list
        self.variable_kb = variable_kb
        self.cc_graph = self.copy_graph()
        self.externs = self._collect_externs(ail_graph, variable_kb)


    def tmp_peephole_optimizations(self, ail_graph):
        # tmp_426 = 32 - tmp_267;
        # tmp_586 = tmp_426 + tmp_267;
        new_blocks = {}

        for node in ail_graph.nodes():
            prev_stmt = None
            new_stmts=[]
            for stmt in node.statements:
                new_stmt=stmt
                if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp) and \
                        isinstance(prev_stmt, Stmt.Assignment) and isinstance(prev_stmt.dst, Expr.Tmp) and \
                        isinstance(stmt.src, Expr.BinaryOp) and stmt.src.op == "Add" and \
                        prev_stmt.dst.likes(stmt.src.operands[0]):

                    if isinstance(prev_stmt.src, Expr.BinaryOp) and prev_stmt.src.op == "Sub" and \
                        isinstance(prev_stmt.src.operands[0], Expr.Const) and \
                        prev_stmt.src.operands[1].likes(stmt.src.operands[1]):
                        new_stmt = Stmt.Assignment(src=prev_stmt.src.operands[0], dst=stmt.dst, idx=stmt.idx, **stmt.tags)
                        import ipdb;ipdb.set_trace()

                elif isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp) and \
                        isinstance(prev_stmt, Stmt.Assignment) and isinstance(prev_stmt.dst, Expr.Tmp) and \
                        isinstance(stmt.src, Expr.BinaryOp) and stmt.src.op == "Sub" and \
                        prev_stmt.dst.likes(stmt.src.operands[0]):

                    if isinstance(prev_stmt.src, Expr.BinaryOp) and prev_stmt.src.op == "Add" and \
                        isinstance(prev_stmt.src.operands[0], Expr.Const) and \
                        prev_stmt.src.operands[1].likes(stmt.src.operands[1]):
                        new_stmt = Stmt.Assignment(src=prev_stmt.src.operands[0], dst=stmt.dst, idx=stmt.idx, **stmt.tags)
                        import ipdb;ipdb.set_trace()

                new_stmts.append(new_stmt)
                if new_stmt != stmt:
                    #skip the modified stmts
                    prev_stmt=None
                else:
                    prev_stmt=stmt

            if new_stmts != node.statements:
                new_block = node.copy()
                new_block.statements = new_stmts
                new_blocks[node] = new_block
        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph



    def and_multiple_conditions(self, ail_graph):

        def find_if_else_triangle(node):
            # find this shape in the graph
            #                       node_a
            #                      /    \
            #                node_b      \
            #                     \      /
            #                      node_c

            succs = list(ail_graph.successors(node))
            merge_point_node = None
            body_node= None
            if len(succs) == 2:
                for succ in succs:
                    preds_of_succ = list(ail_graph.predecessors(succ))
                    if len(preds_of_succ) == 2:
                        for pred in preds_of_succ:
                            if pred in succs:
                                merge_point_node = succ

                if merge_point_node:
                    for succ in succs:
                        if succ != merge_point_node:
                            body_node = succ

            return merge_point_node, body_node

        def same_statements(node_a, node_b):
            new_stmts_a=[]
            new_stmts_b=[]

            #remove the label and jmp before comparing
            for stmt in node_a.statements:
                if not isinstance(stmt, Stmt.Label) and not isinstance(stmt, Stmt.Jump):
                    new_stmts_a.append(stmt)
            for stmt in node_b.statements:
                if not isinstance(stmt, Stmt.Label) and not isinstance(stmt, Stmt.Jump):
                    new_stmts_b.append(stmt)
            if len(new_stmts_a) != len(new_stmts_b):
                return False
            else:
                for i in range(len(new_stmts_a)):
                    if not new_stmts_b[i].likes(new_stmts_a[i]):
                        return False
            return True


        new_blocks = {}
        nodes_to_remove = set()
        edges_to_add = set()
        # merge multiple if else into one by oring the all the conditions in order
        # the body for all the if else is same
        for node in ail_graph.nodes():
            if node in nodes_to_remove:
                continue
            merge_point_a, body_a = find_if_else_triangle(node)
            if merge_point_a in nodes_to_remove:
                continue

            if merge_point_a and len(merge_point_a.statements) == 2:
                merge_point_b, body_b = find_if_else_triangle(merge_point_a)
                if merge_point_b in nodes_to_remove:
                    continue
                if merge_point_b and same_statements(body_a, body_b) and len(merge_point_b.statements) == 2:
                    if node.statements[-1].true_target.value == merge_point_a.addr and \
                        merge_point_a.statements[-1].true_target.value == merge_point_b.addr:
                        new_node = node.copy()
                        new_condition = Expr.BinaryOp(None, "LogicalAnd",
                                                      (new_node.statements[-1].condition, merge_point_a.statements[-1].condition),
                                                      new_node.statements[-1].condition.signed)
                        new_cond_stmt = Stmt.ConditionalJump(None, condition=new_condition,
                                                             true_target=merge_point_a.statements[-1].true_target,
                                                             false_target=merge_point_a.statements[-1].false_target,
                                                             **merge_point_a.statements[-1].tags)
                        new_stmts = new_node.statements[:-1] + [new_cond_stmt]
                        new_node.statements = new_stmts
                        new_blocks[node] = new_node

                        nodes_to_remove.add(body_a)
                        nodes_to_remove.add(merge_point_a)
                        edges_to_add.add((node.addr, merge_point_b.addr))
                        edges_to_add.add((node.addr, body_b.addr))

        for node in nodes_to_remove:
            ail_graph.remove_node(node)

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()


        node_map = {}
        for node in ail_graph.nodes():
            node_map[node.addr] = node

        for n1_addr, n2_addr in edges_to_add:
            ail_graph.add_edge(node_map[n1_addr], node_map[n2_addr])

        return ail_graph
    def conseq_xor_simplification(self, ail_graph):
        # tmp_4075 = 82 ^ tmp_4071;                   ==>>              tmp_4075 = 82 ^ tmp_4071;
        # tmp_4080 = tmp_4075 ^ tmp_4071;                               tmp_4080 = 82;
        new_blocks = {}

        for node in ail_graph.nodes():
            new_stmts = []
            idx=0
            while idx < len(node.statements):
                stmt=node.statements[idx]
                if idx+1 < len(node.statements):
                    nex_stmt=node.statements[idx+1]
                    if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.src, Expr.BinaryOp) and stmt.src.op == "Xor" and \
                        isinstance(nex_stmt, Stmt.Assignment) and isinstance(nex_stmt.src, Expr.BinaryOp) and \
                                nex_stmt.src.op == "Xor" and nex_stmt.src.operands[0].likes(stmt.dst) and \
                                nex_stmt.src.operands[1].likes(stmt.src.operands[1]):
                            new_stmt=Stmt.Assignment(src=stmt.src.operands[0], dst=nex_stmt.dst, idx=stmt.idx, **stmt.tags)
                            new_stmts.append(stmt)
                            new_stmts.append(new_stmt)
                            idx+=1
                    else:
                        new_stmts.append(stmt)
                else:
                    new_stmts.append(stmt)

                idx+=1

            if new_stmts != node.statements:
                new_block = node.copy()
                new_block.statements = new_stmts
                new_blocks[node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def move_common_suffix_to_next_node(self, ail_graph):
        # if (tmp_1369)
        #     {
        #         v20 = v1;
        #     v56 = & v18;
        #     }
        #     else
        #     {
        #         v52 = (v1 >> 10 == 1 ? -1: 1);
        #     v53 = (v1 >> 21 == 1 ? 1: 0);
        #     v54 = (v1 >> 18 == 1 ? 1: 0);
        #     (unsigned int)
        #     v55 = K32EnumProcessModules(v29, & v35, 8, & v31);
        #     v5 = v55;
        #     v26 = ~((int)v5);
        #     v25 = ~((int)v5);
        #     v15 = [D]
        #     amd64g_calculate_rflags_all(0x13 < 64 >, Conv(32->64, ((BitwiseNeg
        #                                                             Load(addr=stack_base-4784, size=4, endness=Iend_LE)) & (
        #                                                               BitwiseNeg
        #                                                               Load(addr=stack_base-4780, size=4, endness=Iend_LE)))), 0x0 < 64 >, 0x0 < 64 >) | v52 & 0x400 | v53 * 0x200000 & 0x200000 | v54 * 0x40000 & 0x40000;
        #     v0 = ~(~(-1 + ((64 & ~(~(v15))) >> 6)) | -5368823256) + ~(~(~(-1 + ((64 & ~(~(v15))) >> 6))) | -5368823472);
        #     if (5369814829 + -(__ROL__(*(v0) ^ (int)v0, 1) - 1) - 919160423 != sub_1400d5150)
        #     {
        #     v20 = v15;
        #     v56 = & v18;
        #     }
        #     else
        #     {
        #     v21 = v15;
        #     v57 = * ((long long * ) & v35);
        #     v7 =[D] amd64g_calculate_rflags_all(0x0 < 64 >, cc_dep1 < 8 >, 0x0 < 64 >, 0x1 < 64 > ) | (v21 >> 10 == 1 ? -1: 1) & 0x400 | (
        #                 v21 >> 21 == 1 ? 1: 0) * 0x200000 & 0x200000 | (v21 >> 18 == 1 ? 1: 0) * 0x40000 & 0x40000;
        #     v3 = K32GetModuleBaseNameA(v29, v57, & v37, 260);
        #     v20 = v7;
        #     v56 = & v18;
        #     }
        #     }
        # move v56=&18 to the common successor
        new_blocks = {}

        for node in ail_graph.nodes():
            if len(list(ail_graph.predecessors(node))) > 1:
                preds = list(ail_graph.predecessors(node))
                common_stmts = preds[0].statements[:]

                for pred in preds[1:]:
                    tmp_comon_stmts = []
                    iter_ind = -1
                    while abs(iter_ind) <= min(len(common_stmts), len(pred.statements)):
                        if common_stmts[iter_ind].likes(pred.statements[iter_ind]) and not isinstance(common_stmts[iter_ind], Stmt.Call):
                            tmp_comon_stmts.append(common_stmts[iter_ind])
                        else:
                            common_stmts = list(reversed(tmp_comon_stmts[:]))
                            break
                        iter_ind=iter_ind-1
                    if len(common_stmts) == 0:
                        #break early if already no matches
                        break

                if len(common_stmts) != 0:
                    keep_jmp_stmt=False
                    if isinstance(common_stmts[-1], Stmt.Jump):
                        keep_jmp_stmt=True

                    #remove these stmts from the parents
                    for pred in preds:
                        new_stmts = pred.statements[:-len(common_stmts)]
                        if keep_jmp_stmt:
                            new_stmts.append(common_stmts[-1])
                        new_block = pred.copy()
                        new_block.statements = new_stmts
                        new_blocks[pred] = new_block

                    new_stmts=[]
                    if isinstance(node.statements[0], Stmt.Label):
                        new_stmts.append(node.statements[0])

                    #add the statement to the common successor
                    if keep_jmp_stmt:
                        #remove jmp stmt when putting to next node
                        new_stmts = new_stmts + common_stmts[:-1]
                    else:
                        new_stmts = new_stmts + common_stmts

                    if isinstance(node.statements[0], Stmt.Label):
                        new_stmts = new_stmts + node.statements[1:]
                    else:
                        new_stmts = new_stmts + node.statements[:]

                    new_block = node.copy()
                    new_block.statements = new_stmts
                    new_blocks[node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def calculate_flags_simplifier(self, ail_graph):
        # this siplifies if (!(((char)[D] x86g_calculate_eflags_all(0xf<32>, Load(addr=0x4260bc0<32>, size=4, endness=Iend_LE), 0x0<32>, 0x0<32>) | 2 | (char)v31 & 0 | (char)(v32 << 21) & 0 | (char)(v33 << 18) & 0) & 64))
        # to this        if (!(((char)[D] x86g_calculate_eflags_all(0xf<32>, Load(addr=0x4260bc0<32>, size=4, endness=Iend_LE), 0x0<32>, 0x0<32>) & 64 ))
        # since we only need the zero bit(indicated by the AND(..., 64)) we can eliminate the OR-ing of other flag bits to the result of x86g_calculate_eflags_all

        new_blocks = {}
        for node in ail_graph:
            if isinstance(node.statements[-1], Stmt.ConditionalJump):
                if isinstance(node.statements[-1].condition, Expr.BinaryOp) and node.statements[-1].condition.op == "CmpEQ" \
                        and isinstance(node.statements[-1].condition.operands[1], Expr.Const) and \
                        node.statements[-1].condition.operands[1].value == 0:

                    # Check if the outermost is AND with 64
                    if isinstance(node.statements[-1].condition.operands[0], Expr.BinaryOp) and \
                            node.statements[-1].condition.operands[0].op == "And" and isinstance(
                        node.statements[-1].condition.operands[0].operands[1], Expr.Const) and \
                            node.statements[-1].condition.operands[0].operands[1].value == 64:

                        if isinstance(node.statements[-1].condition.operands[0].operands[0], Expr.BinaryOp) and \
                                node.statements[-1].condition.operands[0].operands[0].op == "Or" and \
                                isinstance(node.statements[-1].condition.operands[0].operands[0].operands[0],
                                           Expr.BinaryOp) and \
                                node.statements[-1].condition.operands[0].operands[0].operands[0].op == "Or" and \
                                isinstance(
                                    node.statements[-1].condition.operands[0].operands[0].operands[0].operands[0],
                                    Expr.BinaryOp) and \
                                node.statements[-1].condition.operands[0].operands[0].operands[0].operands[
                                    0].op == "Or" and \
                                isinstance(node.statements[-1].condition.operands[0].operands[0].operands[0].operands[
                                               0].operands[0],
                                           Expr.BinaryOp) and \
                                node.statements[-1].condition.operands[0].operands[0].operands[0].operands[0].operands[
                                    0].op == "Or":
                            if node.statements[-1].condition.operands[0].operands[0].operands[0].operands[0].operands[
                                0].operands[0].dirty_expr.cee_name == "x86g_calculate_eflags_all":
                                idx = node.statements[-1].condition.operands[0].operands[0].operands[0].operands[
                                    0].operands[
                                    0].operands[0].idx
                                dirty_expr = node.statements[-1].condition.operands[0].operands[0].operands[0].operands[
                                    0].operands[
                                    0].operands[0].dirty_expr
                                bits = node.statements[-1].condition.operands[0].operands[0].operands[0].operands[
                                    0].operands[
                                    0].operands[0].bits
                                new_cond_stmt = Stmt.ConditionalJump(node.statements[-1].idx,
                                                                     condition=Expr.BinaryOp(
                                                                         node.statements[-1].condition.idx,
                                                                         "CmpEQ", (
                                                                             Expr.BinaryOp(
                                                                                 node.statements[-1].condition.operands[
                                                                                     0].idx,
                                                                                 "And", (
                                                                                     Expr.DirtyExpression(idx,
                                                                                                          dirty_expr,
                                                                                                          bits=bits),
                                                                                     node.statements[
                                                                                         -1].condition.operands[
                                                                                         0].operands[1]),
                                                                                 node.statements[-1].condition.operands[
                                                                                     0].signed,
                                                                                 **
                                                                                 node.statements[-1].condition.operands[
                                                                                     0].tags),
                                                                             node.statements[-1].condition.operands[1]),
                                                                         node.statements[-1].condition.signed,
                                                                         **node.statements[-1].condition.tags),
                                                                     true_target=node.statements[-1].true_target,
                                                                     false_target=node.statements[
                                                                         -1].false_target,
                                                                     **node.statements[-1].tags)

                                new_stmts = node.statements[:-1] + [new_cond_stmt]
                                new_block = node.copy()
                                new_block.statements = new_stmts
                                new_blocks[node] = new_block


        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()
                                                                         
        return ail_graph
    def separate_overlapping_blocks(self, ail_graph):
        # branch that have successors that share the same suffix instructions, we separate it out into a another block
        #
        #               node_a
        #                /\
        #           node_b node_c               node_b is a subset of node_c, with the same suffix insts
        #             /\    /\
        #            /  \  /  \
        #           /    \/    \
        #        node_d node_e node_d                    both node_d are the same node, just for representation they ahve been drawn as separate
        new_blocks = {}
        for node in ail_graph.nodes:
            skip_node = False
            succs = list(ail_graph.successors(node))
            if len(succs) == 2:

                l_succ = succs[0]
                r_succ = succs[1]

                #make sure that they merge immediatley to same succesors as well
                succs_succ_l = set(ail_graph.successors(l_succ))
                succs_succ_r = set(ail_graph.successors(r_succ))

                if succs_succ_l == succs_succ_r and len(l_succ.statements) != len(r_succ.statements):
                    # make sure all the statemetns in the smaller block match the statemetns in the bigger block
                    no_match_stmts = 0
                    for stmt_l, stmt_r in zip(reversed(l_succ.statements), reversed(r_succ.statements)):
                        #we do not check labels
                        if not isinstance(stmt_r, Stmt.Label) and not isinstance(stmt_l, Stmt.Label):
                            if not stmt_l.likes(stmt_r):
                                skip_node = True
                                break
                            no_match_stmts += 1

                    if skip_node:
                        continue

                    if len(l_succ.statements) < len(r_succ.statements):
                        non_match_idx = len(r_succ.statements)-no_match_stmts
                        new_stmts = r_succ.statements[:non_match_idx]

                        #if the remaining stmts have a tmp we cannot separate them
                        for stmt in new_stmts:
                            if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp):
                                skip_node = True
                                break

                        if skip_node:
                            continue

                        new_block = r_succ.copy()
                        new_block.statements = new_stmts

                        new_blocks[r_succ] = new_block

                        for succ_node in succs_succ_r:
                            ail_graph.remove_edge(r_succ, succ_node)

                        ail_graph.add_edge(r_succ, l_succ)

                    else:
                        non_match_idx = len(l_succ.statements) - no_match_stmts
                        new_stmts = l_succ.statements[:non_match_idx]

                        #if the remaining stmts have a tmp we cannot separate them from the other stmts
                        for stmt in new_stmts:
                            if isinstance(stmt, Stmt.Assignment) and isinstance(stmt.dst, Expr.Tmp):
                                skip_node = True
                                break
                        if skip_node:
                            continue

                        new_block = l_succ.copy()
                        new_block.statements = new_stmts

                        new_blocks[l_succ] = new_block

                        for succ_node in succs_succ_l:
                            ail_graph.remove_edge(l_succ, succ_node)

                        ail_graph.add_edge(l_succ, r_succ)

                    if skip_node:
                        continue

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

    def remove_redundant_conditional_check(self, ail_graph):
        # looking for this structure, where node_b  and node_c can be removed as node_c just sets a global var to 1 and
        # then node_b jumps to true branch if the global var is set. This happens in Themida
        #             node_k set g_var=0
        #               |
        #             node_a
        #              /\
        #             / node_c set g_var=1
        #             \  /
        #              \/
        #             node_b check g_var, if set jmp to node_d else jmp to node_e
        #              /\
        #        node_d  node_e
        #
        new_blocks = {}
        to_remove = set()
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            track_tmps=True,
            track_consts=False,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=False,
            dep_graph=True
        )

        for node in ail_graph.nodes():
            succs = list(ail_graph.successors(node))
            if len(succs) == 2:
                global_const_addr = None
                for stmt in reversed(node.statements):
                    # check if the cur node sets global var to 0
                    if isinstance(stmt, ailment.statement.Store) and \
                            isinstance(stmt.addr, ailment.expression.Const) and \
                            isinstance(stmt.data, ailment.expression.Const) and \
                            stmt.data.value == 0:
                        global_const_addr = stmt.addr.value
                        break

                #check if the cur node sets global var to 0
                if global_const_addr:

                    l_succ = succs[0]
                    r_succ = succs[1]

                    merge_point_node = None

                    if len(list(ail_graph.successors(l_succ))) == 2 and len(list(ail_graph.successors(r_succ))) == 1:

                        #check if the left successor is successor fot the right branch
                        if list(ail_graph.successors(r_succ))[0] == l_succ:

                            # check if the right branch sets the globa var to 1
                            if isinstance(r_succ.statements[1], ailment.statement.Store) and \
                                    global_const_addr == r_succ.statements[1].addr.value and \
                                    isinstance(r_succ.statements[1].data, ailment.expression.Const) and \
                                    r_succ.statements[1].data.value == 1 and len(r_succ.statements) == 3:

                                global_store_stmt_idx = 1

                                #check if the left branch  has the second condtional check, and has only one statement(the check)
                                if len(l_succ.statements) == 2 and isinstance(l_succ.statements[1], ailment.statement.ConditionalJump) and \
                                    isinstance(l_succ.statements[1].condition, ailment.expression.BinaryOp):

                                    conditional_check_stmt_idx = 1

                                    codeloc = CodeLocation(r_succ.addr, global_store_stmt_idx, ins_addr=r_succ.statements[1].ins_addr)
                                    matom = atoms.MemoryLocation(addr=r_succ.statements[1].addr.value,
                                                                 size=r_succ.statements[1].size)

                                    defs = list(rd.model.get_defs(matom, codeloc, OP_AFTER))
                                    global_store_def = None
                                    for d in defs:
                                        if d.codeloc == codeloc:
                                            global_store_def = d
                                            break

                                    if not global_store_def:
                                        import ipdb;
                                        ipdb.set_trace()

                                    uses = list(rd.model.all_uses.get_uses(global_store_def))
                                    #make sure there are no other uses for this atom before removing the branches
                                    if len(uses) == 1 and uses[0].block_addr == l_succ.addr and uses[0].ins_addr == l_succ.statements[1].ins_addr and \
                                        uses[0].stmt_idx == conditional_check_stmt_idx:

                                        # check if the conditional check if cmpeq or neq
                                        if l_succ.statements[1].condition.op == "CmpEQ" and \
                                                isinstance(l_succ.statements[1].condition.operands[0], ailment.expression.Load) and \
                                                isinstance(l_succ.statements[1].condition.operands[0].addr, ailment.expression.Const) and \
                                                l_succ.statements[1].condition.operands[0].addr.value == global_const_addr and \
                                                isinstance(l_succ.statements[1].condition.operands[1], ailment.expression.Const) and \
                                                l_succ.statements[1].condition.operands[1].value == 0:

                                            if node.statements[-1].true_target.value == r_succ.addr:
                                                new_true_target = l_succ.statements[1].false_target
                                                new_false_target = l_succ.statements[1].true_target
                                            elif node.statements[-1].true_target.value == l_succ.addr:
                                                new_true_target = l_succ.statements[1].true_target
                                                new_false_target = l_succ.statements[1].false_target

                                            new_cond_stmt = Stmt.ConditionalJump(idx=None, condition=node.statements[-1].condition,
                                                                                 true_target=new_true_target,
                                                                                 false_target=new_false_target,
                                                                                 ins_addr=l_succ.statements[1].ins_addr,
                                                                                 vex_block_addr=l_succ.statements[1].vex_block_addr,
                                                                                 vex_stmt_idx=l_succ.statements[1].vex_stmt_idx,
                                                                                 )
                                            new_block = node.copy()
                                            new_stmts = node.statements[::]

                                            new_stmts[-1] = new_cond_stmt
                                            new_block.statements = new_stmts

                                            new_blocks[node] = new_block

                                            true_succs = list(ail_graph.successors(l_succ))
                                            ail_graph.add_edge(node, true_succs[0])
                                            ail_graph.add_edge(node, true_succs[1])

                                            to_remove.add(l_succ)
                                            to_remove.add(r_succ)

                                        elif l_succ.statements[1].condition.op == "CmpNE" and \
                                                isinstance(l_succ.statements[1].condition.operands[0],
                                                           ailment.expression.Load) and \
                                                isinstance(l_succ.statements[1].condition.operands[0].addr,
                                                           ailment.expression.Const) and \
                                                l_succ.statements[1].condition.operands[0].addr.value == global_const_addr and \
                                                isinstance(l_succ.statements[1].condition.operands[1],
                                                           ailment.expression.Const) and \
                                                l_succ.statements[1].condition.operands[1].value == 0:
                                            print("please implement")
                                            import ipdb;ipdb.set_trace()

                    elif len(list(ail_graph.successors(r_succ))) == 2 and len(list(ail_graph.successors(l_succ))) == 1:
                        if list(ail_graph.successors(l_succ))[0] == r_succ:
                            # check if the left branch sets the globa var to 1
                            if isinstance(l_succ.statements[1], ailment.statement.Store) and \
                                    global_const_addr == l_succ.statements[1].addr.value and \
                                    isinstance(l_succ.statements[1].data, ailment.expression.Const) and \
                                    l_succ.statements[1].data.value == 1:

                                global_store_stmt_idx = 1

                                # check if the right branch  has the second condtional check
                                if len(r_succ.statements) == 2 and isinstance(r_succ.statements[1],
                                                                              ailment.statement.ConditionalJump) and \
                                        isinstance(r_succ.statements[1].condition, ailment.expression.BinaryOp):

                                    conditional_check_stmt_idx = 1

                                    codeloc = CodeLocation(l_succ.addr, global_store_stmt_idx, ins_addr=l_succ.statements[1].ins_addr)
                                    matom = atoms.MemoryLocation(addr=l_succ.statements[1].addr.value,
                                                                 size=l_succ.statements[1].size)

                                    defs = list(rd.model.get_defs(matom, codeloc, OP_AFTER))
                                    global_store_def = None
                                    for d in defs:
                                        if d.codeloc == codeloc:
                                            global_store_def = d
                                            break

                                    if not global_store_def:
                                        import ipdb;ipdb.set_trace()

                                    uses = list(rd.model.all_uses.get_uses(global_store_def))
                                    #make sure there are no other uses for this atom before removing the branches
                                    if len(uses) == 1 and uses[0].block_addr == r_succ.addr and uses[0].ins_addr == r_succ.statements[1].ins_addr and \
                                        uses[0].stmt_idx == conditional_check_stmt_idx:

                                        # check if the conditional check if cmpeq or neq
                                        if r_succ.statements[1].condition.op == "CmpEQ" and \
                                                isinstance(r_succ.statements[1].condition.operands[0],
                                                           ailment.expression.Load) and \
                                                isinstance(r_succ.statements[1].condition.operands[0].addr,
                                                           ailment.expression.Const) and \
                                                r_succ.statements[1].condition.operands[
                                                    0].addr.value == global_const_addr and \
                                                isinstance(r_succ.statements[1].condition.operands[1],
                                                           ailment.expression.Const) and \
                                                r_succ.statements[1].condition.operands[1].value == 0:

                                            if node.statements[-1].true_target.value == l_succ.addr:
                                                new_true_target = r_succ.statements[1].false_target
                                                new_false_target = r_succ.statements[1].true_target
                                            elif node.statements[-1].true_target.value == r_succ.addr:
                                                new_true_target = r_succ.statements[1].true_target
                                                new_false_target = r_succ.statements[1].false_target

                                            new_cond_stmt = Stmt.ConditionalJump(idx=None,
                                                                                 condition=node.statements[-1].condition,
                                                                                 true_target=new_true_target,
                                                                                 false_target=new_false_target,
                                                                                 ins_addr=r_succ.statements[1].ins_addr,
                                                                                 vex_block_addr=r_succ.statements[
                                                                                     1].vex_block_addr,
                                                                                 vex_stmt_idx=r_succ.statements[
                                                                                     1].vex_stmt_idx,
                                                                                 )
                                            new_block = node.copy()
                                            new_stmts = node.statements[::]

                                            new_stmts[-1] = new_cond_stmt
                                            new_block.statements = new_stmts

                                            new_blocks[node] = new_block

                                            true_succs = list(ail_graph.successors(r_succ))
                                            ail_graph.add_edge(node, true_succs[0])
                                            ail_graph.add_edge(node, true_succs[1])

                                            to_remove.add(l_succ)
                                            to_remove.add(r_succ)


        for node in to_remove:
            ail_graph.remove_node(node)

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def consecutive_store_load_across_blocks(self, ail_graph):
        # this handles a very specific case, in future replace with a more generic version
        new_blocks = {}
        for node in ail_graph.nodes():

            preds = list(pred for pred in ail_graph.predecessors(node) if pred is not node)
            succs = list(succ for succ in ail_graph.successors(node) if succ is not node)

            if len(preds) == 1 and len(succs) == 1:
                cur_succ = succs[0]
                succs_of_succ = list(succ for succ in ail_graph.successors(cur_succ) if succ is not cur_succ)
                preds_of_succs = list(succ for succ in ail_graph.predecessors(cur_succ) if succ is not cur_succ)

                if len(succs_of_succ) == 1 and len(preds_of_succs) == 1:

                    if isinstance(node.statements[-1], Stmt.Jump):
                        first_last_stmt = node.statements[-2]
                    else:
                        first_last_stmt = node.statements[-1]
                    if isinstance(cur_succ.statements[0], Stmt.Label):
                        second_first_stmt = cur_succ.statements[1]
                        second_idx = 1
                    else:
                        second_first_stmt = cur_succ.statements[0]
                        second_idx = 0

                    if isinstance(first_last_stmt, Stmt.Store) and \
                            isinstance(first_last_stmt.addr, Expr.Const) and \
                            isinstance(first_last_stmt.data, Expr.BinaryOp) and \
                            first_last_stmt.data.op == "Sub" and \
                            isinstance(first_last_stmt.data.operands[0], Expr.Load) and \
                            isinstance(first_last_stmt.data.operands[0].addr, Expr.Const) and \
                            isinstance(first_last_stmt.data.operands[1], Expr.Const) and \
                            first_last_stmt.addr.value != first_last_stmt.data.operands[0].addr.value:
                        # pattern match this
                        #STORE(addr=0x7ff6b5bfeba0<64>, data=(Load(addr=0x7ff6b5bfebe4<64>, size=8, endness=Iend_LE) - 0x330af03c<64>), size=8, endness=Iend_LE, guard=None)
                        first_store_size = first_last_stmt.data.size
                        first_store_addr = first_last_stmt.addr.value

                        to_replace_with_load_expr = first_last_stmt.data.operands[0]

                        if isinstance(second_first_stmt, Stmt.Assignment) and \
                            isinstance(second_first_stmt.src, Expr.BinaryOp) and \
                            second_first_stmt.src.op == "Add" and \
                            isinstance(second_first_stmt.src.operands[1], Expr.Const) and \
                            isinstance(second_first_stmt.src.operands[0], Expr.Load) and \
                            isinstance(second_first_stmt.src.operands[0].addr, Expr.Const):
                            # pattern match this
                            # rdi<8> = (Load(addr=0x7ff6b5bfeba0<64>, size=8, endness=Iend_LE) + 0x330af06c<64>)
                            second_load_addr = second_first_stmt.src.operands[0].addr.value
                            second_load_size = second_first_stmt.src.operands[0].size

                            if first_store_addr == second_load_addr and first_store_size == second_load_size:
                                simplified_offset = second_first_stmt.src.operands[1].value - first_last_stmt.data.operands[1].value
                                if simplified_offset > 0 and not second_first_stmt.src.signed and not first_last_stmt.data.signed:
                                    # simplify the arithmetic and replace the Load in the second stmt with the store in the first one
                                    new_expr = Expr.BinaryOp(None,
                                                             "Add",
                                                             [to_replace_with_load_expr, Expr.Const(None,
                                                                                                    None,
                                                                                                    simplified_offset,
                                                                                                    second_first_stmt.src.operands[1].bits)],
                                                             False)
                                    new_stmt = Stmt.Assignment(None, second_first_stmt.dst, new_expr, **second_first_stmt.tags)
                                    new_block = cur_succ.copy()
                                    new_stmts = cur_succ.statements[::]

                                    new_stmts[second_idx] = new_stmt
                                    new_block.statements = new_stmts

                                    new_blocks[cur_succ] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def remove_all_empty_nodes(self, ail_graph):
        def handle_node(node: ailment.Block):
            if (len(node.statements) == 1 and isinstance(node.statements[0], ailment.statement.Label)) or \
                (len(node.statements) == 2 and isinstance(node.statements[0], ailment.statement.Label) and \
                 isinstance(node.statements[1], ailment.statement.Jump)) or \
                    len(node.statements) == 0:
                preds = list(pred for pred in ail_graph.predecessors(node) if pred is not node)
                succs = list(succ for succ in ail_graph.successors(node) if succ is not node)
                if len(preds) == 1 and len(succs) == 1:
                    pred = preds[0]
                    succ = succs[0]

                    # update the last statement of pred
                    if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.Jump):
                        last_stmt = pred.statements[-1]
                        last_stmt.target = Expr.Const(None, None, succ.addr, last_stmt.target.bits)
                        ail_graph.add_edge(pred, succ)
                        raise RemoveNodeNotice()

                    # update the last statement of pred
                    elif pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                        value_updated = False
                        last_stmt = pred.statements[-1]
                        if (
                            isinstance(last_stmt.true_target, ailment.Expr.Const)
                            and last_stmt.true_target.value == node.addr
                        ):
                            last_stmt.true_target = Expr.Const(None, None, succ.addr, last_stmt.true_target.bits)
                            value_updated = True
                        if (
                            isinstance(last_stmt.false_target, ailment.Expr.Const)
                            and last_stmt.false_target.value == node.addr
                        ):
                            last_stmt.false_target = Expr.Const(None, None, succ.addr, last_stmt.false_target.bits)
                            value_updated = True

                        if value_updated:
                            ail_graph.add_edge(pred, succ)
                            raise RemoveNodeNotice()
                    elif pred.statements and not isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                        ail_graph.add_edge(pred, succ)
                        raise RemoveNodeNotice()
                elif len(preds) ==2 and len(succs) == 1:
                    succ = succs[0]
                    edges_to_add = set()
                    for pred in preds:
                        # update the last statement of pred
                        if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.Jump):
                            last_stmt = pred.statements[-1]
                            last_stmt.target = Expr.Const(None, None, succ.addr, last_stmt.target.bits)
                            edges_to_add.add((pred, succ))

                        # update the last statement of pred
                        elif pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                            value_updated = False
                            last_stmt = pred.statements[-1]
                            if (
                                isinstance(last_stmt.true_target, ailment.Expr.Const)
                                and last_stmt.true_target.value == node.addr
                            ):
                                last_stmt.true_target = Expr.Const(None, None, succ.addr, last_stmt.true_target.bits)
                                value_updated = True
                            if (
                                isinstance(last_stmt.false_target, ailment.Expr.Const)
                                and last_stmt.false_target.value == node.addr
                            ):
                                last_stmt.false_target = Expr.Const(None, None, succ.addr, last_stmt.false_target.bits)
                                value_updated = True

                            if value_updated:
                                edges_to_add.add((pred, succ))
                        elif pred.statements and not isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                            edges_to_add.add((pred, succ))


                    for n1, n2 in edges_to_add:
                        ail_graph.add_edge(n1, n2)

                    raise RemoveNodeNotice()

                elif not preds or not succs:
                    raise RemoveNodeNotice()

        AILGraphWalker(ail_graph, handle_node, replace_nodes=True).walk()

        return ail_graph

    def themida_cond_simplification(self, ail_graph):
        # g_7ff6b5bfebf4 = [D]amd64g_calculate_rflags_all(0x8 < 64 >,
        #                           Load(addr=(Load(addr=0x7ff6b5bfebe4 < 64 >, size=8, endness=Iend_LE) + 0x20 < 64 >),
        #                                 size=8, endness=Iend_LE), 0xcdcfe0978055 < 64 >,
        #                            0x1 < 64 >) | v6 & 0x400 | v7 * 0x200000 & 0x200000 | v20 * 0x40000 & 0x40000;
        # if (!((char)g_7ff6b5bfebf4 & 64))
        #
        # simplify this to
        #
        # g_7ff6b5bfebf4 = [D]amd64g_calculate_rflags_all(0x8 < 64 >,
        #                           Load(addr=(Load(addr=0x7ff6b5bfebe4 < 64 >, size=8, endness=Iend_LE) + 0x20 < 64 >),
        #                                 size=8, endness=Iend_LE), 0xcdcfe0978055 < 64 >,
        #                            0x1 < 64 >);
        # if (!((char)g_7ff6b5bfebf4 & 64))

        from . import BlockSimplifier

        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            observe_all=False,
            use_callee_saved_regs_at_return=True,
        ).model

        node_dict = {}
        for node in ail_graph.nodes():
            node_dict[node.addr] = node

        simp_cls = ThemidaCondSimplify2(self.project, self.kb, self.function.addr)

        new_blocks = {}
        for node in ail_graph:
            for stmt_idx, stmt in enumerate(node.statements):
                if isinstance(stmt, ailment.statement.ConditionalJump) and \
                        isinstance(stmt.condition, ailment.expression.BinaryOp) and\
                        stmt.condition.op == "CmpEQ" and \
                        isinstance(stmt.condition.operands[0], ailment.expression.BinaryOp) and \
                        stmt.condition.operands[0].op == "And" and \
                        isinstance(stmt.condition.operands[0].operands[0], ailment.expression.Load) and \
                        isinstance(stmt.condition.operands[0].operands[0].addr, ailment.expression.Const) and \
                        isinstance(stmt.condition.operands[0].operands[1], ailment.expression.Const) and \
                        stmt.condition.operands[0].operands[1].value == 64:

                    # this checks for jump condition like this, which means we only care about the zero bit, so we can remove all
                    # the arithmetic that affects the others bits from the def of g_7ff6b5bfebf4
                    # if (!((char)g_7ff6b5bfebf4 & 64))

                    codeloc = CodeLocation(node.addr, stmt_idx, ins_addr=stmt.tags['ins_addr'])
                    matom = atoms.MemoryLocation(addr=stmt.condition.operands[0].operands[0].addr.value,
                                                 size=stmt.condition.operands[0].operands[0].size)
                    cur_defs = list(rd.get_defs(matom, codeloc, OP_BEFORE))

                    if len(cur_defs) == 1:
                        cur_def = cur_defs[0]
                        def_node = node_dict[cur_def.codeloc.block_addr]
                        def_stmt = def_node.statements[cur_def.codeloc.stmt_idx]

                        if isinstance(def_stmt, ailment.statement.Store) and \
                            isinstance(def_stmt.addr, ailment.expression.Const):

                            def _handle_expr(
                                    expr_idx: int, expr, stmt_idx: int, stmt, block):
                                old_expr = expr

                                redo = True
                                while redo:
                                    redo = False
                                    if isinstance(expr, simp_cls.expr_classes):
                                        r = simp_cls.optimize(expr)
                                        if r is not None and r is not expr:
                                            expr = r
                                            redo = True
                                            break

                                if expr is not old_expr:
                                    # continue to process the expr
                                    r = AILBlockWalker._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)
                                    return expr if r is None else r

                                return AILBlockWalker._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)

                            # run expression optimizers
                            walker = AILBlockWalker()
                            walker._handle_expr = _handle_expr
                            new_operand_calc_flag = walker.walk_expression(
                                def_stmt.data)

                            if new_operand_calc_flag:
                                r, new_block = BlockSimplifier._replace_and_build(def_node,
                                                                                  {cur_def.codeloc:
                                                                                       {def_stmt.data: new_operand_calc_flag}}
                                )
                                new_blocks[def_node] = new_block

        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph


    def remove_same_branches(self, ail_graph):
        # this pass removes the branches that are semantically the same, keeping only one of them and remove the conditional check as well
        new_blocks = {}

        nodes_to_remove = set()
        for node in ail_graph.nodes():
            succs = list(ail_graph.successors(node))
            if len(succs) == 2:
                succ_0 = succs[0]
                succ_1 = succs[1]

                is_same = True
                if len(succ_0.statements) == len(succ_1.statements):
                    for i in range(1,len(succ_0.statements)): # skip the label
                        if not succ_0.statements[i].likes(succ_1.statements[i]):
                            is_same = False
                else:
                    is_same = False

                if is_same:
                    if len(list(ail_graph.successors(succ_0))) == 1 and len(list(ail_graph.successors(succ_1))) == 1 \
                            and list(ail_graph.successors(succ_0))[0] == list(ail_graph.successors(succ_1))[0]:
                        nodes_to_remove.add(succ_1)
                        if isinstance(node.statements[-1], ailment.statement.ConditionalJump):
                            new_stmts = node.statements[::]
                            new_stmts = new_stmts[:-1]
                            target_addr = ailment.Expr.Const(None, None, succ_0.addr, node.statements[-1].true_target.bits)
                            new_stmts.append(ailment.statement.Jump(None, target_addr, **node.statements[-1].tags))
                            #node.statements = new_stmts

                            new_block = node.copy()
                            new_block.statements = new_stmts
                            new_blocks[node] = new_block

        for node in nodes_to_remove:
            ail_graph.remove_node(node)

        #rebuild graph
        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph



    def _remove_cyclic_def_use(self, ail_graph):
        # This is an experimental dead assignment elimination for constant addr stores that are in a loop and
        # cannot be eliminated by regular dead assignment elimination because the last definition is used at the beginning of the loop.
        # In this we basically follow the def use chain for each const addr store and see if it ends up in a loop or not.
        # If it does end up in a loop then we can remove all these instructions, if not we do not remove them.
        # this indirectly check if a def ends up being used in a sink like a function argument or a branch condition
        # this analysis may have issues, as right now the use def edges inside a simprocedure are not added to the dep graph
        # so it is enough to check when no more uses are there for a def to assume that the use is a function/sink
        addr_and_idx_to_block = {}
        for block in ail_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            track_tmps=True,
            track_consts=False,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=False,
            dep_graph=True
        )

        possible_global_stores_to_remove = {}
        stmts_to_remove = defaultdict(set)

        def check_use_chain(def_node, root_def_node, visiting_nodes, completed_nodes):
            use_nodes = list(rd.dep_graph._graph.successors(def_node))

            if len(use_nodes) == 0:
                return False

            if def_node in completed_nodes:
                return completed_nodes[def_node]
            elif def_node in visiting_nodes:
                # This means there's a loop, so we can remove the def
                return True
            elif len(rd.all_uses.get_uses(def_node)) > len(use_nodes):
                # there is a use that that does not create a definition like in a guard for a jump or something else
                return False

            visiting_nodes[def_node] = True

            to_remove = True
            for use_node in use_nodes:
                to_remove = to_remove and check_use_chain(use_node, root_def_node, visiting_nodes, completed_nodes)

            # store the results so we don't calculate again and again
            completed_nodes[def_node] = to_remove
            visiting_nodes.pop(def_node)

            return to_remove

        for def_node in rd.dep_graph._graph.nodes():
            visiting_nodes = {}
            completed_nodes = {}
            if isinstance(def_node.codeloc, ExternalCodeLocation):
                continue
            # if already set to false then we do not remove the const address stores
            if def_node not in possible_global_stores_to_remove or possible_global_stores_to_remove[def_node]:
                if check_use_chain(def_node, def_node, visiting_nodes, completed_nodes):
                    possible_global_stores_to_remove[def_node] = True
                else:
                    possible_global_stores_to_remove[def_node] = False

        all_stmts_to_remove = set()
        for def_node in possible_global_stores_to_remove:
            if possible_global_stores_to_remove[def_node]:
                all_stmts_to_remove.add(def_node.codeloc)

        new_blocks = {}
        for block in ail_graph.nodes():
            new_statements = []
            for idx, stmt in enumerate(block.statements):
                codeloc = CodeLocation(block.addr, idx, ins_addr=stmt.ins_addr, block_idx=block.idx)

                skip = False

                if (
                        isinstance(stmt, ailment.statement.Store) and isinstance(stmt.data, ailment.statement.Call)
                ) or (
                        isinstance(stmt, ailment.statement.Call)
                ):
                    skip = True

                if not skip and codeloc in all_stmts_to_remove:
                    continue

                new_statements.append(stmt)

            new_block = block.copy()
            new_block.statements = new_statements
            new_blocks[block] = new_block

        #rebuild graph
        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph


    def _remove_global_self_used_store(self, ail_graph):
        # This is an experimental dead assignment elimination for constant addr stores that are in a loop and
        # cannot be eliminated by regular dead assignment elimination because the last definition is used at the beginning of the loop.
        # In this we basically follow the def use chain for each const addr store and see if it ends up in a loop or not.
        # If it does end up in a loop then we can remove all these instructions, if not we do not remove them.
        # this indirectly check if a def ends up being used in a sink like a function argument or a branch condition
        # this analysis may have issues, as right now the use def edges inside a simprocedure are not added to the dep graph
        # so it is enough to check when no more uses are there for a def to assume that the use is a function/sink
        addr_and_idx_to_block = {}
        for block in ail_graph.nodes():
            addr_and_idx_to_block[(block.addr, block.idx)] = block
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            track_tmps=True,
            track_consts=False,
            # init_context=(),    <-- in case of fire break glass
            observe_all=False,
            use_callee_saved_regs_at_return=False,
            dep_graph=True
        )

        possible_global_stores_to_remove = {}
        stmts_to_remove = defaultdict(set)

        def check_use_chain(def_node, root_def_node, visiting_nodes, completed_nodes):
            use_nodes = list(rd.dep_graph._graph.successors(def_node))

            if len(use_nodes) == 0:
                return False

            if def_node in completed_nodes:
                return completed_nodes[def_node]
            elif def_node in visiting_nodes:
                # This means there's a loop, so we can remove the def
                return True
            elif len(rd.all_uses.get_uses(def_node)) > len(use_nodes):
                # there is a use that that does not create a definition like in a guard for a jump or something else
                return False

            visiting_nodes[def_node] = True

            to_remove = True
            for use_node in use_nodes:
                if (
                        isinstance(use_node.atom, atoms.MemoryLocation) and isinstance(use_node.atom.addr, int)
                        and use_node.atom.addr == root_def_node.atom.addr
                ):
                    to_remove = to_remove and True
                else:
                    to_remove = to_remove and check_use_chain(use_node, root_def_node, visiting_nodes, completed_nodes)

            # store the results so we don't calculate again and again
            completed_nodes[def_node] = to_remove
            visiting_nodes.pop(def_node)

            return to_remove

        for def_node in rd.dep_graph._graph.nodes():
            if isinstance(def_node.atom, atoms.MemoryLocation) and isinstance(def_node.atom.addr, int):
                visiting_nodes = {}
                completed_nodes = {}
                # if already set to false then we do not remove the const address stores
                if def_node.atom.addr not in possible_global_stores_to_remove or possible_global_stores_to_remove[def_node.atom.addr]:
                    if check_use_chain(def_node, def_node, visiting_nodes, completed_nodes):
                        possible_global_stores_to_remove[def_node.atom.addr] = True
                        for node in completed_nodes:
                            stmts_to_remove[def_node.atom.addr].add(node.codeloc)
                    else:
                        possible_global_stores_to_remove[def_node.atom.addr] = False

        all_stmts_to_remove = set()
        for const_addr, loc in stmts_to_remove.items():
            if possible_global_stores_to_remove[const_addr]:
                all_stmts_to_remove.update(loc)

        new_blocks = {}
        for block in ail_graph.nodes():
            new_statements = []
            for idx, stmt in enumerate(block.statements):
                codeloc = CodeLocation(block.addr, idx, ins_addr=stmt.ins_addr, block_idx=block.idx)
                if codeloc in all_stmts_to_remove:
                    continue

                new_statements.append(stmt)

            new_block = block.copy()
            new_block.statements = new_statements
            new_blocks[block] = new_block

        #rebuild graph
        def _handler(node):
            return new_blocks.get(node, None)

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    def simplify_vm_protect_mba_branching_condition(self, ail_graph, jump_addr_to_load_addr_map):
        for node in ail_graph.nodes():
            for stmt in node.statements:
                if isinstance(stmt, ailment.statement.Store) and isinstance(stmt.data, ailment.expression.BinaryOp) and stmt.data.op == "Shr" and isinstance(stmt.data.operands[1], ailment.expression.Const) and stmt.data.operands[1].value == 6:
                    jump_cond_load_addr_map = {}
                    #saved_stmt = stmt
                    saved_stmt = ailment.expression.Load(0, addr=stmt.addr, size=stmt.size, endness=stmt.endness)
                    cur_node = node
                    while not isinstance(cur_node.statements[-1], ailment.statement.ConditionalJump):
                        new_statements = []
                        for cur_node_stmt in cur_node.statements:
                            # skip the first Shr stmt i.e. skip the first stmt of the first node
                            if node is cur_node and stmt is cur_node_stmt:
                                new_statements.append(cur_node_stmt)
                                continue

                            # the first load address
                            if isinstance(cur_node_stmt, ailment.statement.Store) and isinstance(cur_node_stmt.data, ailment.expression.BinaryOp) \
                                    and cur_node_stmt.data.op == "Or" and isinstance(cur_node_stmt.data.operands[1], ailment.expression.Const):
                                # below ..not(addr)
                                load_addr = (1 << cur_node_stmt.data.operands[1].size*8) - 1 - cur_node_stmt.data.operands[1].value
                                ## check if this is the one that needs to be 1 for the branching condition to be true
                                ## if it is Binary op it is probably looking like this
                                #         v37 = !(v35) | !(v37); or v37 = !(v35) & !(v37);
                                #         v39 = !(v37) | -4358253;
                                # which means this condition needs to be 1 to use this address
                                if isinstance(list(ail_graph.predecessors(cur_node))[0].statements[-2].data, ailment.expression.BinaryOp):
                                    jump_cond_load_addr_map[load_addr] = 1
                                else:
                                    jump_cond_load_addr_map[load_addr] = 0

                            if isinstance(cur_node_stmt, ailment.statement.Store) and isinstance(cur_node_stmt.addr, ailment.expression.StackBaseOffset) and cur_node_stmt.addr.offset == saved_stmt.addr.offset:
                                continue
                            else:
                                new_statements.append(cur_node_stmt)
                        cur_node.statements = new_statements

                        cur_node = next(ail_graph.successors(cur_node))

                    # matching the destination jump address and the correct condition i.e. (x>>6 ==1) or (x>>6==0)
                    dst_jump_addr = cur_node.statements[-1].condition.operands[0].value
                    load_addr_from_analysis = jump_addr_to_load_addr_map[dst_jump_addr]

                    # we need to do this becasue the load addr we got during analysis is not the exact same as the one in vex they might be off by +-4 or +-8
                    jump_cond_to_use = None
                    for load_addr_from_vex, jump_cond in jump_cond_load_addr_map.items():
                        if abs(load_addr_from_analysis-load_addr_from_vex) <= 8:
                            jump_cond_to_use = jump_cond


                    new_stmt = ailment.expression.BinaryOp(cur_node.statements[-1].condition.idx,
                                                           cur_node.statements[-1].condition.op,
                                                           (saved_stmt, ailment.expression.Const(None, None, jump_cond_to_use, self.project.arch.bits)),
                                                           cur_node.statements[-1].condition.signed)
                    cur_node.statements[-1].condition = new_stmt

        return ail_graph

    def copy_graph(self) -> networkx.DiGraph:
        """
        Copy AIL Graph.

        :return: A copy of the AIl graph.
        """
        graph_copy = networkx.DiGraph()
        block_mapping = {}
        # copy all blocks
        for block in self.graph.nodes():
            new_block = copy.copy(block)
            new_stmts = copy.copy(block.statements)
            new_block.statements = new_stmts
            block_mapping[block] = new_block
            graph_copy.add_node(new_block)

        # copy all edges
        for src, dst, data in self.graph.edges(data=True):
            new_src = block_mapping[src]
            new_dst = block_mapping[dst]
            graph_copy.add_edge(new_src, new_dst, **data)
        return graph_copy

    @timethis
    def _set_function_graph(self):
        self._func_graph = self.function.graph_ex(exception_edges=self._exception_edges)

    @timethis
    def _remove_alignment_blocks(self):
        """
        Alignment blocks are basic blocks that only consist of nops. They should not be included in the graph.
        """
        for node in list(self._func_graph.nodes()):
            if self._func_graph.in_degree(node) == 0 and CFGBase._is_noop_block(
                self.project.arch, self.project.factory.block(node.addr, node.size)
            ):
                self._func_graph.remove_node(node)

    @timethis
    def _recover_calling_conventions(self, func_graph=None) -> None:
        """
        Examine the calling convention and function prototype for each function called. For functions with missing
        calling conventions or function prototypes, analyze each *call site* and recover the calling convention and
        function prototype of the callee function.

        :return: None
        """

        for node in self.function.transition_graph:
            if (
                isinstance(node, BlockNode)
                and node.addr != self.function.addr
                and self.kb.functions.contains_addr(node.addr)
            ):
                # tail jumps
                target_func = self.kb.functions.get_by_addr(node.addr)
            elif isinstance(node, Function):
                target_func = node
            else:
                continue

            # case 0: the calling convention and prototype are available
            if target_func.calling_convention is not None and target_func.prototype is not None:
                continue

            call_sites = []
            for pred in self.function.transition_graph.predecessors(node):
                call_sites.append(pred)
            # case 1: calling conventions and prototypes are available at every single call site
            if call_sites and all(self.kb.callsite_prototypes.has_prototype(callsite.addr) for callsite in call_sites):
                continue

            # case 2: the callee is a SimProcedure
            if target_func.is_simprocedure:
                cc = self.project.analyses.CallingConvention(target_func)
                if cc.cc is not None and cc.prototype is not None:
                    target_func.calling_convention = cc.cc
                    target_func.prototype = cc.prototype
                    continue

            # case 3: the callee is a PLT function
            if target_func.is_plt:
                cc = self.project.analyses.CallingConvention(target_func)
                if cc.cc is not None and cc.prototype is not None:
                    target_func.calling_convention = cc.cc
                    target_func.prototype = cc.prototype
                    continue
            ##SKIP REST OF THE ANALYSIS FOR DECOMP OF OBFUSCATED CODE...... RUNNING INTO ISSUES WITH USING EXISTING VEX INSTS
            # case 4: fall back to call site analysis
            # for callsite in call_sites:
            #     if self.kb.callsite_prototypes.has_prototype(callsite.addr):
            #         continue
            #
            #     # parse the call instruction address from the edge
            #     callsite_ins_addr = None
            #     edge_data = [
            #         data
            #         for src, dst, data in self.function.transition_graph.in_edges(node, data=True)
            #         if src is callsite
            #     ]
            #     if len(edge_data) == 1:
            #         callsite_ins_addr = edge_data[0].get("ins_addr", None)
            #     if callsite_ins_addr is None:
            #         # parse the block...
            #         callsite_block = self.project.factory.block(callsite.addr, size=callsite.size)
            #         if self.project.arch.branch_delay_slot:
            #             if callsite_block.instructions < 2:
            #                 continue
            #             callsite_ins_addr = callsite_block.instruction_addrs[-2]
            #         else:
            #             if callsite_block.instructions == 0:
            #                 continue
            #             callsite_ins_addr = callsite_block.instruction_addrs[-1]
            #
            #     cc = self.project.analyses.CallingConvention(
            #         None,
            #         analyze_callsites=True,
            #         caller_func_addr=self.function.addr,
            #         callsite_block_addr=callsite.addr,
            #         callsite_insn_addr=callsite_ins_addr,
            #         func_graph=func_graph,
            #     )
            #
            #     if cc.cc is not None and cc.prototype is not None:
            #         self.kb.callsite_prototypes.set_prototype(callsite.addr, cc.cc, cc.prototype, manual=False)
            #         if func_graph is not None and cc.prototype.returnty is not None:
            #             # patch the AIL call statement if we can find one
            #             callsite_ail_block: ailment.Block = next(
            #                 iter(bb for bb in func_graph if bb.addr == callsite.addr), None
            #             )
            #             if callsite_ail_block is not None and callsite_ail_block.statements:
            #                 last_stmt = callsite_ail_block.statements[-1]
            #                 if isinstance(last_stmt, ailment.Stmt.Call) and last_stmt.ret_expr is None:
            #                     if isinstance(cc.cc.RETURN_VAL, SimRegArg):
            #                         reg_offset, reg_size = self.project.arch.registers[cc.cc.RETURN_VAL.reg_name]
            #                         last_stmt.ret_expr = ailment.Expr.Register(
            #                             None,
            #                             None,
            #                             reg_offset,
            #                             reg_size * 8,
            #                             ins_addr=callsite_ins_addr,
            #                             reg_name=cc.cc.RETURN_VAL.reg_name,
            #                         )

        # finally, recover the calling convention of the current function
        if self.function.prototype is None or self.function.calling_convention is None:
            self.project.analyses.CompleteCallingConventions(
                recover_variables=True,
                prioritize_func_addrs=[self.function.addr],
                skip_other_funcs=True,
                skip_signature_matched_functions=False,
                func_graphs={self.function.addr: func_graph} if func_graph is not None else None,
            )

    @timethis
    def _track_stack_pointers(self):
        """
        For each instruction, track its stack pointer offset and stack base pointer offset.

        :return: None
        """

        regs = {self.project.arch.sp_offset}
        if hasattr(self.project.arch, "bp_offset") and self.project.arch.bp_offset is not None:
            regs.add(self.project.arch.bp_offset)

        if self.project.arch.bits == 64:
            regs.add(self.project.arch.registers['r8'][0])
            regs.add(self.project.arch.registers['rsi'][0])
            regs.add(self.project.arch.registers['rbx'][0])
            regs.add(self.project.arch.registers['r11'][0])
            regs.add(self.project.arch.registers['rax'][0])
            regs.add(self.project.arch.registers['rcx'][0])
            regs.add(self.project.arch.registers['rdx'][0])
            regs.add(self.project.arch.registers['rdi'][0])
            regs.add(self.project.arch.registers['r10'][0])
            regs.add(self.project.arch.registers['r9'][0])
            # regs.add(self.project.arch.registers['r12'][0])
            # regs.add(self.project.arch.registers['r13'][0])
            # regs.add(self.project.arch.registers['r14'][0])
            # regs.add(self.project.arch.registers['r15'][0])
        else:
            regs.add(self.project.arch.registers['esi'][0])
            regs.add(self.project.arch.registers['ebx'][0])
            regs.add(self.project.arch.registers['eax'][0])
            regs.add(self.project.arch.registers['edx'][0])
            regs.add(self.project.arch.registers['ecx'][0])
            regs.add(self.project.arch.registers['edi'][0])



        spt = self.project.analyses.StackPointerTracker(self.function, regs, track_memory=self._sp_tracker_track_memory)
        if spt.inconsistent_for(self.project.arch.sp_offset):
            l.warning("Inconsistency found during stack pointer tracking. Decompilation results might be incorrect.")
        return spt

    @timethis
    def _convert_all(self):
        """
        Convert all VEX blocks in the function graph to AIL blocks, and fill self._blocks.

        :return:    None
        """

        for block_node in self._func_graph.nodes():
            ail_block = self._convert(block_node)

            if type(ail_block) is ailment.Block:
                self._blocks_by_addr_and_size[(block_node.addr, block_node.size)] = ail_block

    def _convert(self, block_node):
        """
        Convert a VEX block to an AIL block.

        :param block_node:  A BlockNode instance.
        :return:            An converted AIL block.
        :rtype:             ailment.Block
        """

        # if not type(block_node) is BlockNode:
        #     return block_node

        #block = self.project.factory.block(block_node.addr, block_node.size)

        #block = self.project.factory.block(block_node.addr, block_node.size, cross_insn_opt=False)

        ail_block = ailment.IRSBConverter.convert(block_node.irsb, self._ail_manager)
        return ail_block

    @timethis
    def _replace_single_target_indirect_transitions(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Remove single-target indirect jumps and calls and replace them with direct jumps or calls.
        """
        if self._cfg is None:
            return ail_graph

        for block in ail_graph.nodes():
            if not block.statements:
                continue
            last_stmt = block.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.Call) and not isinstance(last_stmt.target, ailment.Expr.Const):
                # indirect call
                # consult CFG to see if this is a call with a single successor
                node = self._cfg.get_any_node(block.addr)
                if node is None:
                    continue
                successors = self._cfg.get_successors(node, excluding_fakeret=True, jumpkind="Ijk_Call")
                if len(successors) == 1 and not isinstance(
                    self.project.hooked_by(successors[0].addr), UnresolvableCallTarget
                ):
                    # found a single successor - replace the last statement
                    new_last_stmt = last_stmt.copy()
                    new_last_stmt.target = ailment.Expr.Const(None, None, successors[0].addr, last_stmt.target.bits)
                    block.statements[-1] = new_last_stmt

            elif isinstance(last_stmt, ailment.Stmt.Jump) and not isinstance(last_stmt.target, ailment.Expr.Const):
                # indirect jump
                # consult CFG to see if there is a jump with a single successor
                node = self._cfg.get_any_node(block.addr)
                if node is None:
                    continue
                successors = self._cfg.get_successors(node, excluding_fakeret=True, jumpkind="Ijk_Boring")
                if len(successors) == 1 and not isinstance(
                    self.project.hooked_by(successors[0].addr), UnresolvableJumpTarget
                ):
                    # found a single successor - replace the last statement
                    new_last_stmt = last_stmt.copy()
                    new_last_stmt.target = ailment.Expr.Const(None, None, successors[0].addr, last_stmt.target.bits)
                    block.statements[-1] = new_last_stmt

        return ail_graph

    @timethis
    def _replace_tail_jumps_with_calls(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Replace tail jumps them with a return statement and a call expression.
        """
        for block in list(ail_graph.nodes()):
            out_degree = ail_graph.out_degree[block]

            if out_degree != 0:
                continue

            last_stmt = block.statements[-1]
            if isinstance(last_stmt, ailment.Stmt.Jump):
                # jumping to somewhere outside the current function
                # rewrite it as a call *if and only if* the target is identified as a function
                target = last_stmt.target
                if isinstance(target, ailment.Const):
                    target_addr = target.value
                    if self.kb.functions.contains_addr(target_addr):
                        # replace the statement
                        target_func = self.kb.functions.get_by_addr(target_addr)
                        if target_func.returning:
                            ret_reg_offset = self.project.arch.ret_offset
                            ret_expr = ailment.Expr.Register(
                                None,
                                None,
                                ret_reg_offset,
                                self.project.arch.bits,
                                reg_name=self.project.arch.translate_register_name(
                                    ret_reg_offset, size=self.project.arch.bits
                                ),
                            )
                            call_stmt = ailment.Stmt.Call(
                                None,
                                target,
                                calling_convention=None,  # target_func.calling_convention,
                                prototype=None,  # target_func.prototype,
                                ret_expr=ret_expr,
                                **last_stmt.tags,
                            )
                            block.statements[-1] = call_stmt

                            ret_stmt = ailment.Stmt.Return(None, [], **last_stmt.tags)
                            ret_block = ailment.Block(self.new_block_addr(), 1, statements=[ret_stmt])
                            ail_graph.add_edge(block, ret_block, type="fake_return")
                        else:
                            stmt = ailment.Stmt.Call(None, target, **last_stmt.tags)
                            block.statements[-1] = stmt

        return ail_graph

    @timethis
    def _make_ailgraph(self) -> networkx.DiGraph:
        graph = self._function_graph_to_ail_graph(self._func_graph)
        return graph

    def _recover_block_entry_sp(self, ail_graph, stack_pointer_tracker) -> None:
        """
        Fill self._block_entry_sp for the blocks whose entry stack pointer the stack pointer tracker does not know.
        """
        try:
            self._block_entry_sp = recover_block_entry_sp(
                self.project,
                self.function,
                ail_graph,
                spt=stack_pointer_tracker,
                ail_propagator_init_values=self.ail_propagator_init_values,
            )
        except Exception:  # pylint:disable=broad-except
            l.warning("Could not recover block entry stack pointers; blocks the stack pointer tracker cannot "
                      "resolve are assumed to start at stack_base+0.", exc_info=True)
            self._block_entry_sp = {}

    @timethis
    def _simplify_blocks(
        self,
        ail_graph: networkx.DiGraph,
        remove_dead_memdefs=False,
        stack_pointer_tracker=None,
        cache: Optional[Dict[ailment.Block, NamedTuple]] = None,
    ):
        """
        Simplify all blocks in self._blocks.

        :param ail_graph:               The AIL function graph.
        :param stack_pointer_tracker:   The RegisterDeltaTracker analysis instance.
        :param cache:                   A block-level cache that stores reaching definition analysis results and
                                        propagation results.
        :return:                        None
        """

        blocks_by_addr_and_idx: Dict[Tuple[int, Optional[int]], ailment.Block] = {}

        for ail_block in ail_graph.nodes():
            simplified = self._simplify_block(
                ail_block,
                remove_dead_memdefs=remove_dead_memdefs,
                stack_pointer_tracker=stack_pointer_tracker,
                cache=cache,
            )
            key = ail_block.addr, ail_block.idx
            blocks_by_addr_and_idx[key] = simplified

        # update blocks_map to allow node_addr to node lookup
        def _replace_node_handler(node):
            key = node.addr, node.idx
            if key in blocks_by_addr_and_idx:
                return blocks_by_addr_and_idx[key]
            return None

        AILGraphWalker(ail_graph, _replace_node_handler, replace_nodes=True).walk()

        return ail_graph

    def _simplify_block(self, ail_block, remove_dead_memdefs=False, stack_pointer_tracker=None, cache=None):
        """
        Simplify a single AIL block.

        :param ailment.Block ail_block: The AIL block to simplify.
        :param stack_pointer_tracker:   The RegisterDeltaTracker analysis instance.
        :return:                        A simplified AIL block.
        """

        cached_rd, cached_prop = None, None
        cache_item = None
        if cache:
            cache_item = cache.get(ail_block, None)
            if cache_item:
                # cache hit
                cached_rd = cache_item.rd
                cached_prop = cache_item.prop

        init_values = self.ail_propagator_init_values
        entry_sp = self._block_entry_sp.get((ail_block.addr, ail_block.idx))
        if entry_sp is not None:
            init_values = entry_sp_init_values(self.project.arch, ail_block, entry_sp, init_values)

        simp = self.project.analyses.AILBlockSimplifier(
            ail_block,
            self.function.addr,
            remove_dead_memdefs=remove_dead_memdefs,
            stack_pointer_tracker=stack_pointer_tracker,
            peephole_optimizations=self.peephole_optimizations,
            cached_reaching_definitions=cached_rd,
            cached_propagator=cached_prop,
            ail_propagator_init_values=init_values
        )
        # update the cache
        if cache is not None:
            if cache_item:
                del cache[ail_block]
            cache[simp.result_block] = BlockCache(simp._reaching_definitions, simp._propagator)
        return simp.result_block

    @timethis
    def _simplify_function(
        self,
        ail_graph,
        remove_dead_memdefs=False,
        stack_arg_offsets=None,
        unify_variables=False,
        max_iterations: int = 8,
        narrow_expressions=False,
        only_consts=False,
        fold_callexprs_into_conditions=False,
    ) -> None:
        """
        Simplify the entire function until it reaches a fixed point.
        """

        if getattr(self, "_static_slots_promotable", False):
            try:
                promote_static_slots(ail_graph)
            except Exception:  # pylint:disable=broad-except
                l.warning("Promoting static slots failed; continuing without it.", exc_info=True)

        for idx in range(max_iterations):
            simplified = self._simplify_function_once(
                ail_graph,
                remove_dead_memdefs=remove_dead_memdefs,
                unify_variables=unify_variables,
                stack_arg_offsets=stack_arg_offsets,
                # only narrow once
                narrow_expressions=narrow_expressions and idx == 0,
                only_consts=only_consts,
                fold_callexprs_into_conditions=fold_callexprs_into_conditions,
            )
            if not simplified:
                break

    @timethis
    def _simplify_function_once(
        self,
        ail_graph,
        remove_dead_memdefs=False,
        stack_arg_offsets=None,
        unify_variables=False,
        narrow_expressions=False,
        only_consts=False,
        fold_callexprs_into_conditions=False,
    ):
        """
        Simplify the entire function once.

        :return:    None
        """

        simp = self.project.analyses.AILSimplifier(
            self.function,
            func_graph=ail_graph,
            remove_dead_memdefs=remove_dead_memdefs,
            unify_variables=unify_variables,
            stack_arg_offsets=stack_arg_offsets,
            ail_manager=self._ail_manager,
            gp=self.function.info.get("gp", None) if self.project.arch.name in {"MIPS32", "MIPS64"} else None,
            narrow_expressions=narrow_expressions,
            only_consts=only_consts,
            fold_callexprs_into_conditions=fold_callexprs_into_conditions,
            use_callee_saved_regs_at_return=not self._register_save_areas_removed,
            allow_global_dead_ass_elim=self.allow_global_dead_ass_elim,
            ail_propagator_init_values=self.ail_propagator_init_values
        )
        # cache the simplifier's RDA analysis
        self.reaching_definitions = simp._reaching_definitions

        # the function graph has been updated at this point
        return simp.simplified

    @timethis
    def _run_simplification_passes(
        self,
        ail_graph,
        stage: OptimizationPassStage = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION,
        variable_kb=None,
        **kwargs,
    ):
        addr_and_idx_to_blocks: Dict[Tuple[int, Optional[int]], ailment.Block] = {}
        addr_to_blocks: Dict[int, Set[ailment.Block]] = defaultdict(set)

        # update blocks_map to allow node_addr to node lookup
        def _updatedict_handler(node):
            addr_and_idx_to_blocks[(node.addr, node.idx)] = node
            addr_to_blocks[node.addr].add(node)

        AILGraphWalker(ail_graph, _updatedict_handler).walk()

        # Run each pass
        for pass_ in self._optimization_passes:
            if pass_.STAGE != stage:
                continue

            a = pass_(
                self.function,
                blocks_by_addr=addr_to_blocks,
                blocks_by_addr_and_idx=addr_and_idx_to_blocks,
                graph=ail_graph,
                variable_kb=variable_kb,
                **kwargs,
            )
            if a.out_graph:
                # use the new graph
                ail_graph = a.out_graph
                if isinstance(a, RegisterSaveAreaSimplifier):
                    # register save area has been removed - we should no longer use callee-saved registers in RDA
                    self._register_save_areas_removed = True
                    # clear the cached RDA result
                    self.reaching_definitions = None

        return ail_graph

    @timethis
    def _make_argument_list(self) -> List[SimVariable]:
        if self.function.calling_convention is not None and self.function.prototype is not None:
            args: List[SimFunctionArgument] = self.function.calling_convention.arg_locs(self.function.prototype)
            arg_vars: List[SimVariable] = []
            if args:
                arg_names = self.function.prototype.arg_names or [f"a{i}" for i in range(len(args))]
                for idx, arg in enumerate(args):
                    if isinstance(arg, SimRegArg):
                        argvar = SimRegisterVariable(
                            self.project.arch.registers[arg.reg_name][0],
                            arg.size,
                            ident="arg_%d" % idx,
                            name=arg_names[idx],
                            region=self.function.addr,
                        )
                    elif isinstance(arg, SimStackArg):
                        argvar = SimStackVariable(
                            arg.stack_offset,
                            arg.size,
                            base="bp",
                            ident="arg_%d" % idx,
                            name=arg_names[idx],
                            region=self.function.addr,
                        )
                    elif isinstance(arg, SimStructArg):
                        argvar = SimVariable(
                            ident="arg_%d" % idx,
                            name=arg_names[idx],
                            region=self.function.addr,
                            size=arg.size,
                        )
                    else:
                        raise TypeError("Unsupported function argument type %s." % type(arg))
                    arg_vars.append(argvar)
            return arg_vars
        return []

    @timethis
    def _make_callsites(self, ail_graph, stack_pointer_tracker=None):
        """
        Simplify all function call statements.

        :return:    None
        """

        # Computing reaching definitions
        rd = self.project.analyses.ReachingDefinitions(
            subject=self.function,
            func_graph=ail_graph,
            observe_callback=self._make_callsites_rd_observe_callback,
            use_callee_saved_regs_at_return=not self._register_save_areas_removed,
        )

        class TempClass:  # pylint:disable=missing-class-docstring
            stack_arg_offsets = set()

        def _handler(block):
            csm = self.project.analyses.AILCallSiteMaker(
                block,
                reaching_definitions=rd,
                stack_pointer_tracker=stack_pointer_tracker,
                ail_manager=self._ail_manager,
                calls_as_rets=self.calls_as_rets
            )
            if csm.stack_arg_offsets is not None:
                TempClass.stack_arg_offsets |= csm.stack_arg_offsets
            if csm.result_block:
                if csm.result_block != block:
                    ail_block = csm.result_block
                    simp = self.project.analyses.AILBlockSimplifier(
                        ail_block,
                        self.function.addr,
                        stack_pointer_tracker=stack_pointer_tracker,
                        peephole_optimizations=self.peephole_optimizations,
                        stack_arg_offsets=csm.stack_arg_offsets,
                    )
                    return simp.result_block
            return None

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph, TempClass.stack_arg_offsets

    @timethis
    def _make_returns(self, ail_graph: networkx.DiGraph) -> networkx.DiGraph:
        """
        Work on each return statement and fill in its return expressions.
        """

        if self.function.calling_convention is None:
            # unknown calling convention. cannot do much about return expressions.
            return ail_graph

        # Block walker

        def _handle_Return(
            stmt_idx: int, stmt: ailment.Stmt.Return, block: Optional[ailment.Block]
        ):  # pylint:disable=unused-argument
            if (
                block is not None
                and not stmt.ret_exprs
                and self.function.prototype is not None
                and self.function.prototype.returnty is not None
                and type(self.function.prototype.returnty) is not SimTypeBottom
            ):
                new_stmt = stmt.copy()
                ret_val = self.function.calling_convention.return_val(self.function.prototype.returnty)
                if isinstance(ret_val, SimRegArg):
                    reg = self.project.arch.registers[ret_val.reg_name]
                    new_stmt.ret_exprs.append(
                        ailment.Expr.Register(
                            self._next_atom(),
                            None,
                            reg[0],
                            ret_val.size * self.project.arch.byte_width,
                            reg_name=self.project.arch.translate_register_name(reg[0], ret_val.size),
                        )
                    )
                else:
                    l.warning("Unsupported type of return expression %s.", type(ret_val))
                block.statements[stmt_idx] = new_stmt

        def _handler(block):
            walker = ailment.AILBlockWalker()
            # we don't need to handle any statement besides Returns
            walker.stmt_handlers.clear()
            walker.expr_handlers.clear()
            walker.stmt_handlers[ailment.Stmt.Return] = _handle_Return
            walker.walk(block)

        # Graph walker

        AILGraphWalker(ail_graph, _handler, replace_nodes=True).walk()

        return ail_graph

    @timethis
    def _make_function_prototype(self, arg_list: List[SimVariable], variable_kb):
        if self.function.prototype is not None:
            if not self.function.is_prototype_guessed:
                # do not overwrite an existing function prototype
                # if you want to re-generate the prototype, clear the existing one first
                return
            if isinstance(self.function.prototype.returnty, SimTypeFloat) or any(
                isinstance(arg, SimTypeFloat) for arg in self.function.prototype.args
            ):
                # Type inference does not yet support floating point variables, but calling convention analysis does
                # FIXME: remove this branch once type inference supports floating point variables
                return

        variables = variable_kb.variables[self.function.addr]
        func_args = []
        for arg in arg_list:
            func_arg = None
            arg_ty = variables.get_variable_type(arg)
            if arg_ty is None:
                # determine type based on size
                if isinstance(arg, (SimRegisterVariable, SimStackVariable)):
                    if arg.size == 1:
                        func_arg = SimTypeChar()
                    elif arg.size == 2:
                        func_arg = SimTypeShort()
                    elif arg.size == 4:
                        func_arg = SimTypeInt()
                    elif arg.size == 8:
                        func_arg = SimTypeLongLong()
                    else:
                        l.warning("Unsupported argument size %d.", arg.size)
            else:
                func_arg = arg_ty

            func_args.append(func_arg)

        if self.function.prototype is not None and self.function.prototype.returnty is not None:
            returnty = self.function.prototype.returnty
        else:
            returnty = SimTypeInt()

        self.function.prototype = SimTypeFunction(func_args, returnty).with_arch(self.project.arch)
        self.function.is_prototype_guessed = False

    @timethis
    def _recover_and_link_variables(self, ail_graph, arg_list):
        # variable recovery
        tmp_kb = KnowledgeBase(self.project) if self.variable_kb is None else self.variable_kb
        vr = self.project.analyses.VariableRecoveryFast(
            self.function,  # pylint:disable=unused-variable
            func_graph=ail_graph,
            kb=tmp_kb,
            track_sp=False,
            func_args=arg_list,
            unify_variables=False,
        )
        # get ground-truth types
        var_manager = tmp_kb.variables[self.function.addr]
        groundtruth = {}
        for variable in var_manager.variables_with_manual_types:
            vartype = var_manager.variable_to_types.get(variable, None)
            if vartype is not None:
                for tv in vr.var_to_typevars[variable]:
                    groundtruth[tv] = vartype
        # clean up existing types for this function
        var_manager.remove_types()
        # TODO: Type inference for global variables
        # run type inference
        if self._must_struct:
            must_struct = set()
            for var, typevars in vr.var_to_typevars.items():
                if var.ident in self._must_struct:
                    must_struct |= typevars
        else:
            must_struct = None
        try:
            tp = self.project.analyses.Typehoon(
                vr.type_constraints,
                kb=tmp_kb,
                var_mapping=vr.var_to_typevars,
                must_struct=must_struct,
                ground_truth=groundtruth,
            )
            # tp.pp_constraints()
            # tp.pp_solution()
            tp.update_variable_types(
                self.function.addr,
                {v: t for v, t in vr.var_to_typevars.items() if isinstance(v, (SimRegisterVariable, SimStackVariable))},
            )
            tp.update_variable_types(
                "global",
                {
                    v: t
                    for v, t in vr.var_to_typevars.items()
                    if isinstance(v, SimMemoryVariable) and not isinstance(v, SimStackVariable)
                },
            )
        except Exception:  # pylint:disable=broad-except
            l.warning(
                "Typehoon analysis failed. Variables will not have types. Please report to GitHub.", exc_info=True
            )

        # for any left-over variables, assign Bottom type (which will get "corrected" into a default type in
        # VariableManager)
        bottype = SimTypeBottom().with_arch(self.project.arch)
        for var in var_manager._variables:
            if var not in var_manager.variable_to_types:
                var_manager.set_variable_type(var, bottype)

        # Unify SSA variables
        tmp_kb.variables.global_manager.assign_variable_names(labels=self.kb.labels, types={SimMemoryVariable})
        var_manager.unify_variables()
        var_manager.assign_unified_variable_names(
            labels=self.kb.labels,
            arg_names=self.function.prototype.arg_names if self.function.prototype else None,
            reset=self._reset_variable_names,
        )

        # Link variables to each statement
        for block in ail_graph.nodes():
            self._link_variables_on_block(block, tmp_kb)

        if self._cache is not None:
            self._cache.type_constraints = vr.type_constraints
            self._cache.var_to_typevar = vr.var_to_typevars

        return tmp_kb

    def _link_variables_on_block(self, block, kb):
        """
        Link atoms (AIL expressions) in the given block to corresponding variables identified previously.

        :param ailment.Block block: The AIL block to work on.
        :return:                    None
        """

        variable_manager = kb.variables[self.function.addr]
        global_variables = kb.variables["global"]

        for stmt_idx, stmt in enumerate(block.statements):
            stmt_type = type(stmt)
            if stmt_type is ailment.Stmt.Store:
                # find a memory variable
                mem_vars = variable_manager.find_variables_by_atom(block.addr, stmt_idx, stmt, block_idx=block.idx)
                if len(mem_vars) == 1:
                    stmt.variable, stmt.offset = next(iter(mem_vars))
                else:
                    # check if the dest address is a variable
                    stmt: ailment.Stmt.Store
                    # special handling for constant addresses
                    if isinstance(stmt.addr, ailment.Expr.Const):
                        # global variable?
                        variables = global_variables.get_global_variables(stmt.addr.value)
                        if variables:
                            var = next(iter(variables))
                            stmt.variable = var
                            stmt.offset = 0
                    else:
                        self._link_variables_on_expr(
                            variable_manager, global_variables, block, stmt_idx, stmt, stmt.addr
                        )
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.data)

            elif stmt_type is ailment.Stmt.Assignment:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.dst)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.src)

            elif stmt_type is ailment.Stmt.ConditionalJump:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.condition)

            elif stmt_type is ailment.Stmt.Call:
                self._link_variables_on_call(variable_manager, global_variables, block, stmt_idx, stmt, is_expr=False)

            elif stmt_type is ailment.Stmt.Return:
                self._link_variables_on_return(variable_manager, global_variables, block, stmt_idx, stmt)

    def _link_variables_on_return(
        self, variable_manager, global_variables, block: ailment.Block, stmt_idx: int, stmt: ailment.Stmt.Return
    ):
        if stmt.ret_exprs:
            for ret_expr in stmt.ret_exprs:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, ret_expr)

    def _link_variables_on_call(self, variable_manager, global_variables, block, stmt_idx, stmt, is_expr=False):
        if stmt.args:
            for arg in stmt.args:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, arg)
        if not is_expr and stmt.ret_expr:
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, stmt.ret_expr)

    @staticmethod
    def _pick_variable(candidates, size=None):
        """
        One (variable, offset) out of several that variable recovery offers for the same expression.

        The candidates come as a set, and taking "the first" made the output differ from run to run: a slot
        that is read as 8 bytes and whose address is passed to a callee as ``char *`` has an 8-byte and a
        1-byte variable, and the same load was printed as ``v4`` in one run and ``*((long long *)&v4)`` in the
        next.  Prefer the variable of the size being accessed, then the larger one, then go by name.
        """

        def key(item):
            var, offset = item
            var_size = getattr(var, "size", None)
            var_size = var_size if isinstance(var_size, int) else 0
            return (
                0 if size is not None and var_size == size else 1,
                -var_size,
                str(getattr(var, "ident", None) or ""),
                str(getattr(var, "name", None) or ""),
                offset if isinstance(offset, int) else 0,
            )

        return min(candidates, key=key)

    def _link_variables_on_expr(self, variable_manager, global_variables, block, stmt_idx, stmt, expr):
        """
        Link atoms (AIL expressions) in the given expression to corresponding variables identified previously.

        :param variable_manager:    Variable manager of the function.
        :param ailment.Block block: AIL block.
        :param int stmt_idx:        ID of the statement.
        :param stmt:                The AIL statement that `expr` belongs to.
        :param expr:                The AIl expression to work on.
        :return:                    None
        """

        if type(expr) is ailment.Expr.Register:
            # find a register variable
            reg_vars = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            final_reg_vars = set()
            if len(reg_vars) > 1:
                # take phi variables
                for reg_var in reg_vars:
                    if variable_manager.is_phi_variable(reg_var[0]):
                        final_reg_vars.add(reg_var)
            else:
                final_reg_vars = reg_vars
            if len(final_reg_vars) >= 1:
                reg_var, offset = self._pick_variable(final_reg_vars, expr.size)
                expr.variable = reg_var
                expr.variable_offset = offset

        elif type(expr) is ailment.Expr.Load:
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) == 0:
                # if it's a constant addr, maybe it's referencing an extern location
                base_addr, offset = self.parse_variable_addr(expr.addr)
                if offset is not None and isinstance(offset, ailment.Expr.Expression):
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, offset)
                if base_addr is not None:
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, base_addr)

                # if we are accessing the variable directly (offset == 0), we link the variable onto this expression
                if offset == 0 or (isinstance(offset, ailment.Expr.Const) and offset.value == 0):
                    if "reference_variable" in base_addr.tags:
                        expr.variable = base_addr.reference_variable
                        expr.variable_offset = base_addr.reference_variable_offset

                if base_addr is None and offset is None:
                    # this is a local variable
                    self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.addr)
                    if "reference_variable" in expr.addr.tags and expr.addr.reference_variable is not None:
                        # copy over the variable to this expr since the variable on a constant is supposed to be a
                        # reference variable.
                        expr.variable = expr.addr.reference_variable
                        expr.variable_offset = expr.addr.reference_variable_offset
            else:
                if len(variables) > 1:
                    l.error(
                        "More than one variable are available for atom %s. Consider fixing it using phi nodes.", expr
                    )
                var, offset = self._pick_variable(variables, expr.size)
                expr.variable = var
                expr.variable_offset = offset

        elif type(expr) is ailment.Expr.BinaryOp:
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = self._pick_variable(variables, getattr(expr, "size", None))
                expr.variable = var
                expr.variable_offset = offset
            else:
                self._link_variables_on_expr(
                    variable_manager, global_variables, block, stmt_idx, stmt, expr.operands[0]
                )
                self._link_variables_on_expr(
                    variable_manager, global_variables, block, stmt_idx, stmt, expr.operands[1]
                )

        elif type(expr) is ailment.Expr.UnaryOp:
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = self._pick_variable(variables, getattr(expr, "size", None))
                expr.variable = var
                expr.variable_offset = offset
            else:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.operand)

        elif type(expr) is ailment.Expr.Convert:
            self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.operand)

        elif type(expr) is ailment.Expr.ITE:
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = self._pick_variable(variables, getattr(expr, "size", None))
                expr.variable = var
                expr.variable_offset = offset
            else:
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.cond)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.iftrue)
                self._link_variables_on_expr(variable_manager, global_variables, block, stmt_idx, stmt, expr.iffalse)

        elif isinstance(expr, ailment.Expr.BasePointerOffset):
            variables = variable_manager.find_variables_by_atom(block.addr, stmt_idx, expr, block_idx=block.idx)
            if len(variables) >= 1:
                var, offset = self._pick_variable(variables, getattr(expr, "size", None))
                expr.variable = var
                expr.variable_offset = offset

        elif isinstance(expr, ailment.Expr.Const):
            # custom string?
            if hasattr(expr, "custom_string") and expr.custom_string is True:
                s = self.kb.custom_strings[expr.value]
                expr.tags["reference_values"] = {
                    SimTypePointer(SimTypeChar().with_arch(self.project.arch)).with_arch(self.project.arch): s.decode(
                        "ascii"
                    ),
                }
            else:
                # global variable?
                global_vars = global_variables.get_global_variables(expr.value)
                if not global_vars:
                    # detect if there is a related symbol
                    if self.project.loader.find_object_containing(expr.value):
                        symbol = self.project.loader.find_symbol(expr.value)
                        if symbol is not None:
                            # Create a new global variable if there isn't one already
                            global_vars = global_variables.get_global_variables(symbol.rebased_addr)
                            if not global_vars:
                                global_var = SimMemoryVariable(symbol.rebased_addr, symbol.size, name=symbol.name)
                                global_variables.add_variable("global", global_var.addr, global_var)
                                global_vars = {global_var}
                if global_vars:
                    global_var = next(iter(global_vars))
                    expr.tags["reference_variable"] = global_var
                    expr.tags["reference_variable_offset"] = 0

        elif isinstance(expr, ailment.Stmt.Call):
            self._link_variables_on_call(variable_manager, global_variables, block, stmt_idx, expr, is_expr=True)

    def _function_graph_to_ail_graph(self, func_graph, blocks_by_addr_and_size=None):
        if blocks_by_addr_and_size is None:
            blocks_by_addr_and_size = self._blocks_by_addr_and_size

        node_to_block_mapping = {}
        graph = networkx.DiGraph()

        for node in func_graph.nodes():
            ail_block = blocks_by_addr_and_size.get((node.addr, node.size), node)
            node_to_block_mapping[node] = ail_block

            if ail_block is not None:
                graph.add_node(ail_block)

        for src_node, dst_node, data in func_graph.edges(data=True):
            src = node_to_block_mapping[src_node]
            dst = node_to_block_mapping[dst_node]

            if dst is not None:
                graph.add_edge(src, dst, **data)

        return graph

    def _rewrite_ite_expressions(self, ail_graph):
        cfg = self._cfg
        for block in list(ail_graph):
            if cfg is not None and block.addr in cfg.jump_tables:
                continue

            ite_ins_addrs = []
            for stmt in block.statements:
                if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                    if stmt.ins_addr not in ite_ins_addrs:
                        ite_ins_addrs.append(stmt.ins_addr)

            if ite_ins_addrs:
                block_addr = block.addr
                for ite_ins_addr in ite_ins_addrs:
                    block_addr = self._create_triangle_for_ite_expression(ail_graph, block_addr, ite_ins_addr)
                    if block_addr is None or block_addr >= block.addr + block.original_size:
                        break

    def _create_triangle_for_ite_expression(self, ail_graph, block_addr: int, ite_ins_addr: int):
        # lift the ite instruction to get its size
        ite_insn_size = self.project.factory.block(ite_ins_addr, num_inst=1).size
        if ite_insn_size <= 2:  # we need an address for true_block and another address for false_block
            return None

        # relift the head and the ITE instruction
        new_head = self.project.factory.block(
            block_addr, size=ite_ins_addr - block_addr + ite_insn_size, cross_insn_opt=False
        )
        new_head_ail = ailment.IRSBConverter.convert(new_head.vex, self._ail_manager)
        # remove all statements between the ITE expression and the very end of the block
        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(new_head_ail.statements):
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None

        ite_expr: ailment.Expr.ITE = ite_expr_stmt.src
        new_head_ail.statements = new_head_ail.statements[:ite_expr_stmt_idx]
        # build the conditional jump
        true_block_addr = ite_ins_addr + 1
        false_block_addr = ite_ins_addr + 2
        cond_jump_stmt = ailment.Stmt.ConditionalJump(
            ite_expr_stmt.idx,
            ite_expr.cond,
            ailment.Expr.Const(None, None, true_block_addr, self.project.arch.bits, **ite_expr_stmt.tags),
            ailment.Expr.Const(None, None, false_block_addr, self.project.arch.bits, **ite_expr_stmt.tags),
            **ite_expr_stmt.tags,
        )
        new_head_ail.statements.append(cond_jump_stmt)

        # build the true block
        true_block = self.project.factory.block(ite_ins_addr, num_inst=1)
        true_block_ail = ailment.IRSBConverter.convert(true_block.vex, self._ail_manager)
        true_block_ail.addr = true_block_addr

        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(true_block_ail.statements):
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None

        true_block_ail.statements[ite_expr_stmt_idx] = ailment.Stmt.Assignment(
            ite_expr_stmt.idx, ite_expr_stmt.dst, ite_expr_stmt.src.iftrue, **ite_expr_stmt.tags
        )

        # build the false block
        false_block = self.project.factory.block(ite_ins_addr, num_inst=1)
        false_block_ail = ailment.IRSBConverter.convert(false_block.vex, self._ail_manager)
        false_block_ail.addr = false_block_addr

        ite_expr_stmt_idx = None
        ite_expr_stmt = None
        for idx, stmt in enumerate(false_block_ail.statements):
            if isinstance(stmt, ailment.Stmt.Assignment) and isinstance(stmt.src, ailment.Expr.ITE):
                ite_expr_stmt_idx = idx
                ite_expr_stmt = stmt
                break
        if ite_expr_stmt_idx is None:
            return None

        false_block_ail.statements[ite_expr_stmt_idx] = ailment.Stmt.Assignment(
            ite_expr_stmt.idx, ite_expr_stmt.dst, ite_expr_stmt.src.iffalse, **ite_expr_stmt.tags
        )

        original_block = next(iter(b for b in ail_graph if b.addr == block_addr))

        original_block_in_edges = list(ail_graph.in_edges(original_block))
        original_block_out_edges = list(ail_graph.out_edges(original_block))

        # build the target block if the target block does not exist in the current function
        end_block_addr = ite_ins_addr + ite_insn_size
        if block_addr < end_block_addr < block_addr + original_block.original_size:
            end_block = self.project.factory.block(
                ite_ins_addr + ite_insn_size,
                size=block_addr + original_block.original_size - (ite_ins_addr + ite_insn_size),
                cross_insn_opt=False,
            )
            end_block_ail = ailment.IRSBConverter.convert(end_block.vex, self._ail_manager)
        else:
            try:
                end_block_ail = next(iter(b for b in ail_graph if b.addr == end_block_addr))
            except StopIteration:
                return None

        # last check: if the first instruction of the end block has Sar, then we bail (due to the peephole optimization
        # SarToSignedDiv)
        for stmt in end_block_ail.statements:
            if stmt.ins_addr > end_block_ail.addr:
                break
            if (
                isinstance(stmt, ailment.Stmt.Assignment)
                and isinstance(stmt.src, ailment.Expr.BinaryOp)
                and stmt.src.op == "Sar"
            ):
                return None

        ail_graph.remove_node(original_block)

        if end_block_ail not in ail_graph:
            # newly created. add it and the necessary edges into the graph
            for _, dst in original_block_out_edges:
                if dst is original_block:
                    ail_graph.add_edge(end_block_ail, new_head_ail)
                else:
                    ail_graph.add_edge(end_block_ail, dst)

        # in edges
        for src, _ in original_block_in_edges:
            if src is original_block:
                # loop
                ail_graph.add_edge(end_block_ail, new_head_ail)
            else:
                ail_graph.add_edge(src, new_head_ail)

        # triangle
        ail_graph.add_edge(new_head_ail, true_block_ail)
        ail_graph.add_edge(new_head_ail, false_block_ail)
        ail_graph.add_edge(true_block_ail, end_block_ail)
        ail_graph.add_edge(false_block_ail, end_block_ail)

        return end_block_ail.addr

    @staticmethod
    def _remove_redundant_jump_blocks(ail_graph):
        def first_conditional_jump(block: ailment.Block) -> Optional[ailment.Stmt.ConditionalJump]:
            for stmt in block.statements:
                if isinstance(stmt, ailment.Stmt.ConditionalJump):
                    return stmt
            return None

        def patch_conditional_jump_target(cond_jump_stmt: ailment.Stmt.ConditionalJump, old_addr: int, new_addr: int):
            if (
                isinstance(cond_jump_stmt.true_target, ailment.Expr.Const)
                and cond_jump_stmt.true_target.value == old_addr
            ):
                cond_jump_stmt.true_target.value = new_addr
            if (
                isinstance(cond_jump_stmt.false_target, ailment.Expr.Const)
                and cond_jump_stmt.false_target.value == old_addr
            ):
                cond_jump_stmt.false_target.value = new_addr

        # note that blocks don't have labels inserted at this point
        for node in list(ail_graph.nodes):
            if (
                len(node.statements) == 1
                and isinstance(node.statements[0], ailment.Stmt.Jump)
                and isinstance(node.statements[0].target, ailment.Expr.Const)
            ):
                jump_target = node.statements[0].target.value
                succs = list(ail_graph.successors(node))
                if len(succs) == 1 and succs[0].addr == jump_target:
                    preds = list(ail_graph.predecessors(node))
                    if len(preds) == 1 and ail_graph.out_degree[preds[0]] == 2:
                        # remove this node
                        for pred in preds:
                            if pred.statements:
                                last_stmt = pred.statements[-1]
                                if (
                                    isinstance(last_stmt, ailment.Stmt.Jump)
                                    and isinstance(last_stmt.target, ailment.Expr.Const)
                                    and last_stmt.target.value == node.addr
                                ):
                                    last_stmt.target.value = succs[0].addr
                                elif isinstance(last_stmt, ailment.Stmt.ConditionalJump):
                                    patch_conditional_jump_target(last_stmt, node.addr, succs[0].addr)
                                first_cond_jump = first_conditional_jump(pred)
                                if first_cond_jump is not None and first_cond_jump is not last_stmt:
                                    patch_conditional_jump_target(first_cond_jump, node.addr, succs[0].addr)
                            ail_graph.add_edge(pred, succs[0])
                        ail_graph.remove_node(node)

    @staticmethod
    def _insert_block_labels(ail_graph):
        for node in ail_graph.nodes:
            node: ailment.Block
            lbl = ailment.Stmt.Label(None, f"LABEL_{node.addr:x}", node.addr, block_idx=node.idx)
            node.statements.insert(0, lbl)

    @staticmethod
    def _collect_externs(ail_graph, variable_kb):
        global_vars = variable_kb.variables.global_manager.get_variables()
        walker = ailment.AILBlockWalker()
        variables = set()

        def handle_expr(
            expr_idx: int,
            expr: ailment.expression.Load,
            stmt_idx: int,
            stmt: ailment.statement.Statement,
            block: Optional[ailment.Block],
        ):
            if expr is None:
                return None
            for v in [
                getattr(expr, "variable", None),
                expr.tags.get("reference_variable", None) if hasattr(expr, "tags") else None,
            ]:
                if v and v in global_vars:
                    variables.add(v)
            return ailment.AILBlockWalker._handle_expr(walker, expr_idx, expr, stmt_idx, stmt, block)

        def handle_Store(stmt_idx: int, stmt: ailment.statement.Store, block: Optional[ailment.Block]):
            if stmt.variable and stmt.variable in global_vars:
                variables.add(stmt.variable)
            return ailment.AILBlockWalker._handle_Store(walker, stmt_idx, stmt, block)

        walker.stmt_handlers[ailment.statement.Store] = handle_Store
        walker._handle_expr = handle_expr
        AILGraphWalker(ail_graph, walker.walk).walk()
        return variables

    def _next_atom(self) -> int:
        return self._ail_manager.next_atom()

    @staticmethod
    def _make_callsites_rd_observe_callback(ob_type, **kwargs):
        if ob_type != "insn":
            return False
        stmt = kwargs.pop("stmt")
        op_type = kwargs.pop("op_type")
        return isinstance(stmt, ailment.Stmt.Call) and op_type == OP_BEFORE

    def parse_variable_addr(self, addr: ailment.Expr.Expression) -> Optional[Tuple[Any, Any]]:
        if isinstance(addr, ailment.Expr.Const):
            return addr, 0
        if isinstance(addr, ailment.Expr.BinaryOp):
            if addr.op == "Add":
                op0, op1 = addr.operands
                if (
                    isinstance(op0, ailment.Expr.Const)
                    and self.project.loader.find_object_containing(op0.value) is not None
                ):
                    return op0, op1
                elif (
                    isinstance(op1, ailment.Expr.Const)
                    and self.project.loader.find_object_containing(op1.value) is not None
                ):
                    return op1, op0
                return op0, op1  # best-effort guess
        return None, None

    def new_block_addr(self) -> int:
        """
        Return a block address that does not conflict with any existing blocks.

        :return:    The block address.
        """
        if self._new_block_addrs:
            new_addr = max(self._new_block_addrs) + 1
        else:
            new_addr = max(self.function.block_addrs_set) + 2048
        self._new_block_addrs.add(new_addr)
        return new_addr

    @staticmethod
    @timethis
    def remove_empty_nodes(graph: networkx.DiGraph) -> networkx.DiGraph:
        def handle_node(node: ailment.Block):
            if not node.statements:
                preds = list(pred for pred in graph.predecessors(node) if pred is not node)
                succs = list(succ for succ in graph.successors(node) if succ is not node)
                if len(preds) == 1 and len(succs) == 1:
                    pred = preds[0]
                    succ = succs[0]
                    value_updated = False
                    # update the last statement of pred
                    if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                        last_stmt = pred.statements[-1]
                        if (
                            isinstance(last_stmt.true_target, ailment.Expr.Const)
                            and last_stmt.true_target.value == node.addr
                        ):
                            last_stmt.true_target.value = succ.addr
                            value_updated = True
                        if (
                            isinstance(last_stmt.false_target, ailment.Expr.Const)
                            and last_stmt.false_target.value == node.addr
                        ):
                            last_stmt.false_target.value = succ.addr
                            value_updated = True

                    if value_updated:
                        graph.add_edge(pred, succ)
                        raise RemoveNodeNotice()
                elif len(preds) >= 1 and len(succs) == 1:
                    succ = succs[0]
                    branch_updates = 0
                    for pred in preds:
                        # test how many last statements of pred can potentially be updated
                        if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                            last_stmt = pred.statements[-1]
                            if (
                                isinstance(last_stmt.true_target, ailment.Expr.Const)
                                and last_stmt.true_target.value == node.addr
                            ):
                                branch_updates += 1
                            if (
                                isinstance(last_stmt.false_target, ailment.Expr.Const)
                                and last_stmt.false_target.value == node.addr
                            ):
                                branch_updates += 1

                    if branch_updates == len(preds):
                        # actually do the update
                        for pred in preds:
                            graph.add_edge(pred, succ)
                            if pred.statements and isinstance(pred.statements[-1], ailment.Stmt.ConditionalJump):
                                last_stmt = pred.statements[-1]
                                if (
                                    isinstance(last_stmt.true_target, ailment.Expr.Const)
                                    and last_stmt.true_target.value == node.addr
                                ):
                                    last_stmt.true_target.value = succ.addr
                                if (
                                    isinstance(last_stmt.false_target, ailment.Expr.Const)
                                    and last_stmt.false_target.value == node.addr
                                ):
                                    last_stmt.false_target.value = succ.addr
                        raise RemoveNodeNotice()
                elif not preds or not succs:
                    raise RemoveNodeNotice()

        AILGraphWalker(graph, handle_node, replace_nodes=True).walk()
        return graph


register_analysis(Clinic, "Clinic")
