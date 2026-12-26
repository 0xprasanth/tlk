_tlk() {
    local cur=${COMP_WORDS[COMP_CWORD]} cmd=${COMP_WORDS[1]} file
    local options="--help"
    COMPREPLY=()
    if (( COMP_CWORD == 1 )); then
        COMPREPLY=( $(compgen -W 'lock view edit unlock status verify passwd --help --version' -- "$cur") )
        return
    fi

    case "$cmd" in
        lock) options+=" --keep-original" ;;
        view|edit|unlock|status|verify|passwd) ;;
        *) return ;;
    esac
    local arg=2
    if [[ $cmd == lock && ${COMP_WORDS[2]} == --keep-original && $COMP_CWORD -gt 2 ]]; then
        arg=3
    fi
    if (( COMP_CWORD == 2 )) && [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$options" -- "$cur") )
    elif (( COMP_CWORD == arg )) ||
         [[ $COMP_CWORD == $((arg + 1)) && ${COMP_WORDS[arg]} == -- ]]; then
        while IFS= read -r file; do
            COMPREPLY+=("$file")
        done < <(compgen -f -- "$cur")
    fi
}
complete -o filenames -F _tlk tlk
