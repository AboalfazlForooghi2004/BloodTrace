# BloodTrace contextual completion (source after compinit)
function _bloodtrace() {
# BloodTrace contextual completion
local -a args cand
if (( CURRENT > 2 )); then args=("${words[2,CURRENT-1]}"); fi
cand=("${(@f)$(command bloodtrace __complete -- "${args[@]}" "$PREFIX")}")
(( ${#cand} )) && compadd -- "${cand[@]}"
}
compdef _bloodtrace bloodtrace
