#!/bin/bash
#######################################################################
# Copyright (c) 2026 ENEO Tecnologia S.L.
# This file is part of redBorder.
# redBorder is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
# redBorder is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
# You should have received a copy of the GNU Affero General Public License
# along with redBorder. If not, see <http://www.gnu.org/licenses/>.
#######################################################################

# Postfix content filter of the mail gateway (master.cf, pipe service rb_filter):
#   argv=rb_mail_filter.sh -f ${sender} -- ${recipient} ${client_address}
#
# It saves the mail in the spool and runs rb_mail_dissection on it. A clean
# mail goes back to postfix with sendmail (which does not run the content
# filter again); a mail that has to stay in quarantine is kept in the spool.
# Any error of the dissection lets the mail through, so the gateway never
# loses mail because of the analysis.

SPOOL_DIR=${RB_MAIL_SPOOL_DIR:-/var/spool/rb_mail_filter}
DISSECTION=/usr/lib/redborder/bin/rb_mail_dissection
SENDMAIL="/usr/sbin/sendmail -G -i"
TAG=rb_mail_filter

# Exit codes from <sysexits.h>
EX_TEMPFAIL=75
EX_USAGE=64
EXIT_QUARANTINE=11

[ $# -ge 4 ] || { echo "Usage: $0 -f sender -- recipient... client_address"; exit $EX_USAGE; }

# The last argument is the client address, the rest go back to sendmail
CLIENT_IP="${@: -1}"
SENDMAIL_ARGS=("${@:1:$(($#-1))}")

cd "$SPOOL_DIR" || { echo "$SPOOL_DIR does not exist"; exit $EX_TEMPFAIL; }
umask 027

ID="$(date +%s%N)"
MAIL_FILE="$ID.eml"
ENV_FILE="$ID.env"

cleanup() {
  rm -f "$MAIL_FILE" "$ENV_FILE"
}

# Envelope: sender in the first line, then one recipient per line
{
  sender=""
  recipients=()
  args=("${SENDMAIL_ARGS[@]}")
  i=0
  while [ $i -lt ${#args[@]} ]; do
    case "${args[$i]}" in
      -f) i=$((i+1)); sender="${args[$i]}" ;;
      --) recipients=("${args[@]:$((i+1))}"); break ;;
    esac
    i=$((i+1))
  done
  echo "$sender"
  printf '%s\n' "${recipients[@]}"
} > "$ENV_FILE" || { echo "Cannot save the envelope"; cleanup; exit $EX_TEMPFAIL; }

cat > "$MAIL_FILE" || { echo "Cannot save the mail"; cleanup; exit $EX_TEMPFAIL; }

"$DISSECTION" "$SPOOL_DIR/$MAIL_FILE" --ip "$CLIENT_IP"
ret=$?

if [ $ret -eq $EXIT_QUARANTINE ]; then
  logger -t $TAG -p mail.info "Mail $ID from <${sender}> kept in quarantine"
  exit 0
fi

[ $ret -ne 0 ] && logger -t $TAG -p mail.warning "rb_mail_dissection failed ($ret) on mail $ID, it is delivered without analysis"

# Back to postfix. If it fails, postfix keeps the mail and tries again later.
$SENDMAIL "${SENDMAIL_ARGS[@]}" < "$MAIL_FILE" || { cleanup; exit $EX_TEMPFAIL; }
cleanup
exit 0
