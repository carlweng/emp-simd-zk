find_package(emp-ot)

find_path(VOLE_INCLUDE_DIR vole/vole.h)

include(FindPackageHandleStandardArgs)

find_package_handle_standard_args(vole DEFAULT_MSG VOLE_INCLUDE_DIR)

if(VOLE_FOUND)
	set(VOLE_INCLUDE_DIRS ${EMP-OT_INCLUDE_DIRS} ${VOLE_INCLUDE_DIR})
	set(VOLE_LIBRARIES ${EMP-OT_LIBRARIES})
endif()
