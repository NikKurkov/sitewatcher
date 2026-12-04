#!/bin/sh
# MOS volumes belong to one service, so the worker that shares the web app's database runs beside it here.
if [ "$MOS_APP_SCHEME" = "https" ]; then
  export SITEWATCHER_WEB_HTTPS=1
fi
(while true; do sitewatcher worker; sleep 10; done) &
exec "$@"
