#!/bin/sh
# Stands in for zword 0.2.1 in tests/zword.rs: the same commands and reply shapes, for functions
# of binfera/tests/fixtures/aarch64_decompiler/pie.elf at the file's own addresses.
[ "$1" = "--version" ] && { echo "zword 0.2.1 (commit test, test)"; exit 0; }
command=$1 address=$5 # COMMAND ID --store STORE ADDRESS ...
case "$command $address $*" in
    prepare*) printf '%s\n' '{"status":"partial","binary_id":"id"}' ;;
    # `caller`: a comment, a token with a cast, a string token, a name without a token, a raw
    # address, and a second page.
    "decompile 0x10384 "*"--offset 0"*) printf '%s\n' '{"status":"partial","address":"0x10384","complete_text":false,"decompilation":{"status":"complete","confidence":{"heuristic_arity_calls":1,"live_unknown_values":0}},"lines":[
        {"text":"// assumes: aapcs64 at 1 call","source":null},
        {"text":"uint64_t sub_10384(uint64_t x0) {","source":null,"tokens":[[9,9,4,0,1,2,2,66436]]},
        {"text":"    sub_1035c((uint64_t)&g_30568, \"g_30568\");","source":{"address":"0x10388"},"control_address":"0x1038c","tokens":[[4,9,4,0,1,2,2,66396],[14,18,3,0,1,2,2,"0x30568"],[34,9,3,0,1,2,2,197992]]}]}' ;;
    "decompile 0x10384 "*"--offset 3"*) printf '%s\n' '{"status":"partial","address":"0x10384","complete_text":true,"lines":[
        {"text":"    return *(uint64_t*)0x30568 + 0x30568 + g_30570 + g_10400[x0];","source":{"address":66452}},
        {"text":"}","source":null}]}' ;;
    # `ninth`: zword sees the middle of another function until it is told a start is here.
    "decompile 0x1035c "*--assume-entry*) printf '%s\n' '{"status":"complete","address":"0x1035c","complete_text":true,"decompilation":{"status":"complete"},"lines":[{"text":"void sub_1035c() {"},{"text":"}"}]}' ;;
    "decompile 0x1035c "*) printf '%s\n' '{"status":"complete","address":"0x10344","complete_text":true,"lines":[{"text":"void wrong() {}"}]}' ;;
    *) printf '%s\n' '{"status":"error","message":"no such function"}'; exit 1 ;;
esac
