# BloodTrace contextual completion
_bloodtrace() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    mapfile -t COMPREPLY < <(command bloodtrace __complete -- "${COMP_WORDS[@]:1:COMP_CWORD-1}" "$cur")
    compopt -o filenames 2>/dev/null || true
}
complete -F _bloodtrace bloodtrace
