# Run by the tapes, then loaded again as the disposable Bash session's rcfile.
if [[ $- != *i* ]]; then
    set -eu
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    home=$(mktemp -d)
    trap 'rm -rf -- "$home"' EXIT
    cd -- "$home"
    env -i PATH="$repo/bin:$PATH" HOME="$home" TERM="${TERM:-xterm-256color}" \
        XDG_CACHE_HOME="$home/cache" SEC_FILE="$home/demo.sops.yaml" \
        SOPS_AGE_KEY_FILE="$home/keys.txt" DEMO_SCENE="$1" \
        bash --noprofile --rcfile "$repo/assets/demo-shell.sh" -i
    exit
fi

seed() {
    printf 'synthetic-fixture-%s\n' "$2" | sec set "$@"
}

if ! (
    sec init && sec unset default EXAMPLE_KEY &&
    case "$DEMO_SCENE" in
        run)
            seed demo TOKEN -m 'Demo API token' &&
            seed demo OTHER -m 'Not selected'
            ;;
        links)
            seed github GH_TOKEN -m 'GitHub API token'
            ;;
        expiry)
            seed demo OLD_TOKEN -e 2020-01-01T00:00:00Z -m 'Retired token' &&
            seed demo CI_TOKEN -e 3d1h -m 'Rotate soon'
            ;;
        *) exit 1 ;;
    esac
) >/dev/null 2>&1; then
    printf 'Unable to initialize isolated sec demo fixture.\n' >&2
    exit 1
fi

case "$DEMO_SCENE" in
    run) title='01 / Scoped execution' ;;
    links) title='02 / Linked secrets' ;;
    expiry) title='03 / Expiry and cleanup' ;;
esac
HISTFILE=/dev/null
PS1='\n\[\e[1;36m\]$\[\e[0m\] '
PS2='\[\e[36m\]>\[\e[0m\] '
printf '\033[2J\033[H\033[1;35msec\033[0m  \033[1;37m%s\033[0m\n' "$title"
