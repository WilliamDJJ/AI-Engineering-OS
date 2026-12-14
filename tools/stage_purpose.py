"""Closed purposes of this three-job recipe; runtime questions grant no authority."""
from stage_io import require
PURPOSES=('staging','compiler-observation')
RUNTIME_QUESTIONS=('frontend_resource_dir','arm64_interface_compatibility','swift_module_imports','direct_link_abi_libraries','denied_cache_writes','native15_timing')
def validate(purpose,safety,questions):
 require(purpose in PURPOSES,'STAGE_PURPOSE')
 require(type(safety) is list and safety==[],'UNRESOLVED_SAFETY')
 require(type(questions) is list and all(type(x) is str for x in questions) and len(questions)==len(set(questions)) and all(x in RUNTIME_QUESTIONS for x in questions),'RUNTIME_QUESTION_CONTRACT')
 require(purpose=='compiler-observation' or questions==[],'STAGING_RUNTIME_UNRESOLVED')
 return {'purpose':purpose,'safety_unresolved':safety,'runtime_questions':questions,'installation_admitted':False,'production_admitted':False}
