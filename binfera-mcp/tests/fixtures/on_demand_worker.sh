#!/bin/sh
dir=${0%/*}
profiles='{"4096":{"features":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"sites":[[4096,"14"]]},"8192":{"features":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0],"sites":[]}}'
case "$1" in
    --decompile-serve)
        printf '%s\n' "$$" >> "$dir/workers"
        printf '%s\n' '{"type":"ready","functions":[4096,8192],"names":{"4096":"main_fn","8192":"helper"},"arch":"x86-64","triage":'"$profiles"'}'
        while IFS= read -r request; do
            if [ -f "$dir/crash" ]; then
                rm "$dir/crash"
                exit 7
            fi
            case "$request" in
                '{"address":4096}')
                    printf '%s\n' '{"type":"function","address":4096,"name":"main_fn","text":"int main_fn(int param_1) { return helper(param_1); }","calls":[8192],"asm":[[4096,"90","nop"],[4097,"c3","ret"]]}'
                    ;;
                '{"address":8192}')
                    printf '%s\n' '{"type":"function","address":8192,"name":"helper","text":"int helper(int n) { return n; }","asm":[]}'
                    ;;
                *) exit 1 ;;
            esac
        done
        ;;
    --decompile-all)
        for i in $(seq 500); do
            [ -f "$dir/release" ] && break
            sleep 0.02
        done
        printf '%s\n' '{"type":"start","functions":[4096,8192],"names":{"4096":"main_fn","8192":"helper"},"triage":'"$profiles"'}'
        printf '%s\n' '{"type":"function","address":4096,"name":"main_fn","text":"int main_fn(int param_1) { return helper(param_1) + 1; }","calls":[8192],"asm":[[4096,"90","nop"],[4097,"c3","ret"]]}'
        printf '%s\n' '{"type":"function","address":8192,"name":"helper","text":"int helper(int n) { return n; }","asm":[]}'
        printf '%s\n' '{"type":"done"}'
        ;;
    --image-info)
        printf '%s\n' '{"sections":[],"entry":4096}'
        ;;
    --json)
        if [ -f "$dir/wait-capa" ]; then
            for i in $(seq 500); do
                [ -f "$dir/release-capa" ] && break
                sleep 0.02
            done
        fi
        printf '%s\n' '{"rules":{"behavior":{"meta":{"scopes":{"static":"instruction"}},"matches":[[{"type":"absolute","value":4097}]]},"other":{"meta":{"scopes":{"static":"function"}},"matches":[[{"type":"absolute","value":4096}]]},"family":{"meta":{"namespace":"malware-family/example","scopes":{"static":"function"}},"matches":[[{"type":"absolute","value":8192}]]}}}'
        ;;
    *) exit 1 ;;
esac
