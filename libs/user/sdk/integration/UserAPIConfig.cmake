if(NOT CMAKE_SYSTEM_NAME STREQUAL "Leeward" OR NOT LEEWARD_SDK_VERSION STREQUAL "@VERSION@")
    set(UserAPI_FOUND FALSE)
    set(UserAPI_NOT_FOUND_MESSAGE "Configure a new build directory with --toolchain ${CMAKE_CURRENT_LIST_DIR}/leeward.cmake")
    return()
endif()

if(NOT TARGET UserAPI::user_types)
    add_library(UserAPI::user_types INTERFACE IMPORTED)
    set_target_properties(UserAPI::user_types PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${LEEWARD_SDK_ROOT}/Include/${LEEWARD_SDK_MAJOR}/shared")
endif()

if(NOT TARGET UserAPI::user_api)
    add_library(UserAPI::user_api STATIC IMPORTED)
    set_target_properties(UserAPI::user_api PROPERTIES
        IMPORTED_LOCATION "${LEEWARD_SDK_ROOT}/Lib/${LEEWARD_SDK_MAJOR}/um/${LEEWARD_ARCH}/user_api.lib"
        INTERFACE_INCLUDE_DIRECTORIES "${LEEWARD_SDK_ROOT}/Include/${LEEWARD_SDK_MAJOR}/um"
        INTERFACE_LINK_LIBRARIES UserAPI::user_types)
endif()
