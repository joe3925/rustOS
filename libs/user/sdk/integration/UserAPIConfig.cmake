if(NOT CMAKE_SYSTEM_NAME STREQUAL "KernelName" OR NOT KERNELNAME_SDK_VERSION STREQUAL "@VERSION@")
    set(UserAPI_FOUND FALSE)
    set(UserAPI_NOT_FOUND_MESSAGE "Configure a new build directory with --toolchain ${CMAKE_CURRENT_LIST_DIR}/kernelname.cmake")
    return()
endif()

if(NOT TARGET UserAPI::user_types)
    add_library(UserAPI::user_types INTERFACE IMPORTED)
    set_target_properties(UserAPI::user_types PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${KERNELNAME_SDK_ROOT}/Include/${KERNELNAME_SDK_MAJOR}/shared")
endif()

if(NOT TARGET UserAPI::user_api)
    add_library(UserAPI::user_api STATIC IMPORTED)
    set_target_properties(UserAPI::user_api PROPERTIES
        IMPORTED_LOCATION "${KERNELNAME_SDK_ROOT}/Lib/${KERNELNAME_SDK_MAJOR}/um/${KERNELNAME_ARCH}/user_api.lib"
        INTERFACE_INCLUDE_DIRECTORIES "${KERNELNAME_SDK_ROOT}/Include/${KERNELNAME_SDK_MAJOR}/um"
        INTERFACE_LINK_LIBRARIES UserAPI::user_types)
endif()
