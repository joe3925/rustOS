#include <user_api.h>

__declspec(noreturn) void user_start(const UserProcessStartup *startup) {
    if (!startup || startup->version != USER_PROCESS_STARTUP_VERSION) {
        user_process_exit(1);
    } else {
        user_process_exit(user_main(startup));
    }
    __builtin_trap();
}
