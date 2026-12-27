display dialog "Remove KernelName SDK @MAJOR@ and its installed tools? Other SDK versions and your projects will stay in place." buttons {"Cancel", "Uninstall"} default button "Cancel" cancel button "Cancel" with icon caution
try
    do shell script "/bin/bash @SDK_ROOT@/build/@MAJOR@/uninstall" with administrator privileges
on error reason number code
    if code is not -128 then display alert "Could not remove KernelName SDK @MAJOR@" message reason as critical
    return
end try
display dialog "Removed KernelName SDK @MAJOR@. Open a new login shell to refresh PATH." buttons {"OK"} default button "OK"
