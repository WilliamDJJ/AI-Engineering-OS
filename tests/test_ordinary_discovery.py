"""Finite inventories for the ordinary entry, selected independently per family.

Every family has one enclosing original 35s end. No automatic family restart.
Receipt/gate mutations are saved-data tests after actual collected executions.
"""
FAMILIES={
 'multiplicity_normal':['multiplicity6'],
 'multiplicity_counts':['multiplicity0','multiplicity1','multiplicity2','multiplicity3','multiplicity4','multiplicity5','multiplicity7','multiplicity8'],
 'multiplicity_binding':['multiplicity_spelling','multiplicity_value','multiplicity_duplicate','multiplicity_order','multiplicity_module','multiplicity_role','multiplicity_segment_after','multiplicity_recipe_after'],
 'grammar_saved_repair':['header66','recipe_after'],
 'grammar_normal':['header66'],
 'grammar_bounds':['recipe151','header67','recipe152'],
 'grammar_operands':['assert_missing','assert_wrong','abi_missing','abi_wrong','header_duplicate_value','header_duplicate_flag','header_unknown','header_path_operand','header_wrong_standalone'],
 'grammar_binding':['header_order','header_segment','header_module','header_alias','header_after','recipe_after'],
 'grammar_original':['original_header_form','original_header66'],
 'sdk_positive':['sdk_aliases'],
 'sdk_binding':['sdk_unlisted','sdk_escape','sdk_wrong_role','sdk_wrong_root','sdk_link_swap','sdk_target_swap','sdk_prefix_missing','sdk_prefix_hash'],
 'sdk_consumer':['sdk_graph_mismatch','sdk_spelling_mismatch','sdk_module_mismatch','sdk_after_link','sdk_after_object'],
 'sdk_original':['sdk_original_alias','sdk_original_mismatch'],
 'normal':['normal'],
 'capture':['blocked_output','blocked_close','host_output_block','host_output_oversize','capture_close_after','required_read_block','required_close_block','gate_close_after'],
 'required':['missing_receipt','empty_receipt','malformed_receipt','failed_receipt','stale_receipt','wrong_receipt_binding','gate_empty','gate_malformed','gate_failed','gate_stale','gate_wrong_binding'],
 'ends':['inherited_end','expired','collection_unknown'],
}
REFUSALS=set(sum(FAMILIES.values(),[]))-{'normal','inherited_end','sdk_aliases','header66','recipe151','multiplicity6','multiplicity0','multiplicity1'}

from discovery_support.object_cases import FAMILIES as OBJECT_FAMILIES,CASES as OBJECT_CASES
FAMILIES.update(OBJECT_FAMILIES)
REFUSALS.update(n for n,c in OBJECT_CASES.items() if not c[0])

from integrated_cases import FAMILIES as INTEGRATED_FAMILIES,CASES as INTEGRATED_CASES
FAMILIES.update(INTEGRATED_FAMILIES)
REFUSALS.update(n for n,v in INTEGRATED_CASES.items() if not v[0])

# Single-mode registrations for an isolated saved-assessment pilot.
FAMILIES['diagnostic_sdk_mismatch']=['sdk_graph_mismatch']
FAMILIES['diagnostic_header_alias']=['header_alias']
