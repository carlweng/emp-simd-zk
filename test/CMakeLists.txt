#Testing macro
macro (add_test_executable_with_lib _name libs)
    add_executable(test_${_name} "${_name}.cpp")
    target_link_libraries(test_${_name} ${EMP-OT_LIBRARIES} ${NAME} seal-4.0)
endmacro()

macro (add_test_case _name)
	add_test_executable_with_lib(${_name} "")
  	add_test(NAME ${_name} COMMAND "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test_${_name}" WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/")
endmacro()

macro (add_test_case_with_run _name)
	add_test_executable_with_lib(${_name} "")
	add_test(NAME ${_name} COMMAND "./run" "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test_${_name}" WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/")

endmacro()

# Test cases
#add_test_case(mult_gate_info)
#add_test_case(ahe)
#add_test_case(lagrange)
#add_test_case(auth_he)
#add_test_case(auth_dual)
add_test_case(zk_protocol)
add_test_case(mixed_circuit)
add_test_case(polynomial_operation)
add_test_case(general_zk)
add_test_case(bench_general_zk)
