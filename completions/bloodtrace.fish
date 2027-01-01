# BloodTrace contextual completion
function __bloodtrace_complete
    set -l args (commandline -opc)
    set -e args[1]
    set -l current (commandline -ct)
    if not set -q current[1]
        set current ''
    end
    command bloodtrace __complete -- $args "$current"
end
complete -c bloodtrace -f -a '(__bloodtrace_complete)'
