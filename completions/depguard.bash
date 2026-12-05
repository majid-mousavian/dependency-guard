# Author: Majid Mousavian Nezhadsadeghi
# Bash completion for depguard.

_depguard() {
    local cur prev commands flags
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    commands="scan install audit explain version help"
    flags="--online --strict --json --no-color --config --registry --timeout --path --allow-scripts --dry-run"

    case "$prev" in
        --config|--registry|--path|--timeout)
            return 0
            ;;
    esac

    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
        return 0
    fi

    COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
    return 0
}

complete -F _depguard depguard
