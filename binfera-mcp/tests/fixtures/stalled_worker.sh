#!/bin/sh
printf '%s\n' '{"type":"ready","functions":[4096]}'
IFS= read -r request
exec sleep 60
