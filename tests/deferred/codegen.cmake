# Stand-in for `rexglue codegen`: writes one generated source and the sources.cmake listing it.
file(MAKE_DIRECTORY ${GEN})
configure_file(${FIXTURE}/fake_recomp.cpp ${GEN}/deferred_recomp.0.cpp COPYONLY)
file(WRITE ${GEN}/sources.cmake "set(GENERATED_SOURCES \"${GEN}/deferred_recomp.0.cpp\")\n")
file(TOUCH ${GEN}/codegen.build.stamp)
