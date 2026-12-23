from typing import List, Type

from .a_div_const_add_a_mul_n_div_const import ADivConstAddAMulNDivConst
from .a_mul_const_div_shr_const import AMulConstDivShrConst
from .a_shl_const_sub_a import AShlConstSubA
from .a_sub_a_div import ASubADiv
from .a_sub_a_div_const_mul_const import ASubADivConstMulConst
from .arm_cmpf import ARMCmpF
from .bswap import Bswap
from .coalesce_same_cascading_ifs import CoalesceSameCascadingIfs
from .constant_derefs import ConstantDereferences
from .const_mull_a_shift import ConstMullAShift
from .extended_byte_and_mask import ExtendedByteAndMask
from .remove_empty_if_body import RemoveEmptyIfBody
from .remove_redundant_ite_branch import RemoveRedundantITEBranches
from .single_bit_xor import SingleBitXor
from .a_sub_a_sub_n import ASubASubN
from .conv_a_sub0_shr_and import ConvASub0ShrAnd
from .eager_eval import EagerEvaluation
from .one_sub_bool import OneSubBool
from .bool_expr_xor_1 import BoolExprXor1
from .bitwise_or_to_logical_or import BitwiseOrToLogicalOr
from .binary_op_canonicalization import BinaryOpCanonicalization
from .remove_redundant_bitmasks import RemoveRedundantBitmasks
from .remove_redundant_nots import RemoveRedundantNots
from .remove_redundant_negations import RemoveRedundantNegations
from .remove_redundant_reinterprets import RemoveRedundantReinterprets
from .remove_redundant_shifts import RemoveRedundantShifts
from .remove_redundant_shifts_around_comparators import RemoveRedundantShiftsAroundComparators
from .simplify_pc_relative_loads import SimplifyPcRelativeLoads
from .basepointeroffset_add_n import BasePointerOffsetAddN
from .basepointeroffset_and_mask import BasePointerOffsetAndMask
from .remove_redundant_conversions import RemoveRedundantConversions
from .remove_cascading_conversions import RemoveCascadingConversions
from .conv_shl_shr import ConvShlShr
from .rewrite_constant_offset_loads import RewriteConstantOffsetLoads
from .rewrite_mips_gp_loads import RewriteMipsGpLoads
from .remove_noop_conversions import RemoveNoopConversions
from .rewrite_bit_extractions import RewriteBitExtractions
from .remove_redundant_ite_comparisons import RemoveRedundantITEComparisons
from .single_bit_cond_to_boolexpr import SingleBitCondToBoolExpr
from .sar_to_signed_div import SarToSignedDiv
from .xor_simplifications import XorSimplifications
from .remove_redundant_and import RemoveRedundantAnds
from .vm_protect_sub_as_not import VMPSubAsNot
from .conv_load_64_to_32 import ConvLoad
from .tidy_stack_addr import TidyStackAddr
from .invert_negated_logical_conjuction_disjunction import InvertNegatedLogicalConjunctionsAndDisjunctions
from .rol_ror import RolRorRewriter
from .a_two_sub_to_add import TwoSubToAdd
from .a_div_mod_divisor_size import DivModDivisorSize
from .remove_redundant_ite import RedundantITE
from .remove_id_ac_d_flags import RemoveIdFlag
from .remove_redundant_conditional_jump import RemoveRedunCondJump
from .remove_unused_ndep import RemoveUnusedNdeps
from .flag_condition_recovery import FlagConditionRecovery
from .masked_select_to_ite import MaskedSelectToITE
from .ite_hoist import ITEHoisting
from .vm_condition_evaluation import VMConditionEvaluation, VMConditionSnapshot
from .static_store_load_forwarding import StaticStoreLoadForwarding
from .bitwise_canonicalization import BitwiseCanonicalization
from .equality_with_offset import EqualityWithOffset
from .divmod_of_zero_extended import DivModOfZeroExtended
#from .inlined_strcpy import InlinedStrcpy
#from .inlined_strcpy_consolidation import InlinedStrcpyConsolidation

from .base import (
    PeepholeOptimizationExprBase,
    PeepholeOptimizationStmtBase,
    PeepholeOptimizationMultiStmtBase,
    PeepholeOptimizationBlockBase,
)

BLOCK_OPTS: List[Type[PeepholeOptimizationBlockBase]] = []
MULTI_STMT_OPTS: List[Type[PeepholeOptimizationMultiStmtBase]] = []
STMT_OPTS: List[Type[PeepholeOptimizationStmtBase]] = []
EXPR_OPTS: List[Type[PeepholeOptimizationExprBase]] = []

_g = globals().copy()
for v in _g.values():
    if isinstance(v, type) and issubclass(v, PeepholeOptimizationExprBase) and v is not PeepholeOptimizationExprBase:
        EXPR_OPTS.append(v)

    if isinstance(v, type) and issubclass(v, PeepholeOptimizationStmtBase) and v is not PeepholeOptimizationStmtBase:
        STMT_OPTS.append(v)

    if (
        isinstance(v, type)
        and issubclass(v, PeepholeOptimizationMultiStmtBase)
        and v is not PeepholeOptimizationMultiStmtBase
    ):
        MULTI_STMT_OPTS.append(v)

    if isinstance(v, type) and issubclass(v, PeepholeOptimizationBlockBase) and v is not PeepholeOptimizationBlockBase:
        BLOCK_OPTS.append(v)

_g = None
