#!/usr/bin/env bash
# Entrada do contêiner: shell interativo, ou executa o comando recebido. Ao sair, devolve os arquivos ao usuário do host.
cd /case 2>/dev/null || true
if [ "$#" -gt 0 ]; then
  LAB_QUIET=1 bash --rcfile /etc/lab/bashrc -ic "$*"
else
  bash --rcfile /etc/lab/bashrc -i
fi
rc=$?
[ -n "${HOST_UID:-}" ] && chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" /case 2>/dev/null
exit $rc
