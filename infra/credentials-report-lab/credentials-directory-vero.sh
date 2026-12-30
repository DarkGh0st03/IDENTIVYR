#!/usr/bin/env bash
# Real-source laboratory for credentials-report on Active Directory. Assumes a real Samba AD domain controller is up
# (infra/active-directory-lab/ad-lab.sh bootstrap/identity/credential). It seeds, under OU=cred-lab, user and computer
# accounts whose dates cover every case (normal, never-expiring password, must-change, account with an expiry date,
# a never-used computer with no lastLogonTimestamp, and a computer with a known lastLogonTimestamp), and denies the
# discovery identity the read of accountExpires on one user with a real ACL. It runs the REAL ActiveDirectoryConnector
# with collect-account-dates=true through the real projection and the REAL reader (CredentialsDirectoryReal), then
# compares EVERY date against the controller's own FILETIME values (converted to ISO), in BOTH directions. The script
# fails if a date disagrees, if the denial did not take (checked by binding as the discovery identity), if cl.denied
# is not not-observed, or — negative control — if a date deliberately shifted by one hour is NOT caught. Appends one
# line to /etc/hosts.
#
# Environment: IDV_AD_CONTAINER (default identivyr-admin-ad-dc), IDV_AD_CRED_DIR, IDV_AD_PASSWORD_FILE.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
CRED="${IDV_AD_CRED_DIR:-$REPO/.lab-data/identivyr-admin/active-directory}"
PW_FILE="${IDV_AD_PASSWORD_FILE:-$REPO/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password}"
DOMAIN="DC=lab,DC=identivyr,DC=test"
OU="OU=cred-lab,$DOMAIN"
HOST=dc1.lab.identivyr.test
SAM=/var/lib/samba/private/sam.ldb
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true' EXIT

DC=$(docker ps --filter "name=${IDV_AD_CONTAINER:-identivyr-admin-ad-dc}" -q | head -1)
[ -n "$DC" ] || { echo "no DC container"; exit 1; }
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$DC")
USER=$(grep '^user=' "$CRED/connector.properties" | cut -d= -f2)
SID=$(grep '^domain-sid=' "$CRED/connector.properties" | cut -d= -f2)
READER_SAM=${USER%@*}
dc() { docker exec -i "$DC" "$@"; }

# a known lastLogonTimestamp for the "used" computer: a fixed FILETIME (the comparator converts it and matches it).
USED_FT=133619616000000000

# ---- seed fixtures (idempotent) ------------------------------------------------------------------------
dc ldbsearch -H "$SAM" -b "$OU" -s base dn >/dev/null 2>&1 || \
  printf 'dn: %s\nobjectClass: organizationalUnit\n\n' "$OU" | dc ldbadd -H "$SAM" >/dev/null
cu() { dc samba-tool user show "$1" >/dev/null 2>&1 || dc samba-tool user create "$1" 'Aa1!Aa1!Aa1!xZ' --userou="OU=cred-lab" >/dev/null; }
cu cl.normal; cu cl.neverexp; cu cl.mustchg; cu cl.acctexp; cu cl.denied
dc ldbmodify -H "$SAM" >/dev/null <<EOF
dn: CN=cl.neverexp,$OU
changetype: modify
replace: userAccountControl
userAccountControl: 66048
EOF
dc ldbmodify -H "$SAM" >/dev/null <<EOF
dn: CN=cl.mustchg,$OU
changetype: modify
replace: pwdLastSet
pwdLastSet: 0
EOF
dc samba-tool user setexpiry cl.acctexp --days=30 >/dev/null
dc samba-tool computer show CL-NEWPC >/dev/null 2>&1 || dc samba-tool computer create CL-NEWPC --computerou="OU=cred-lab" >/dev/null
dc samba-tool computer show CL-USEDPC >/dev/null 2>&1 || dc samba-tool computer create CL-USEDPC --computerou="OU=cred-lab" >/dev/null
# a computer that HAS a last sign-in: set lastLogonTimestamp to a known FILETIME (pwdLastSet is guarded by
# Samba's password module, so we read its real value as ground truth instead of setting it)
dc ldbmodify -H "$SAM" >/dev/null <<EOF
dn: CN=CL-USEDPC,$OU
changetype: modify
replace: lastLogonTimestamp
lastLogonTimestamp: $USED_FT
EOF
# deny the discovery identity the read of accountExpires (schemaIDGUID bf967915-...) on cl.denied — a real ACL
dc samba-tool dsacl set --objectdn="CN=cl.denied,$OU" \
  --sddl="(OD;;RP;bf967915-0de6-11d0-a285-00aa003049e2;;$(dc samba-tool user show "$READER_SAM" --attributes=objectSid 2>/dev/null | grep -i '^objectSid:' | awk '{print $2}'))" >/dev/null

# ---- verify the deny actually took: bind AS the discovery identity (the reader) and read accountExpires ----
NET=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$DC")
IMG=$(docker inspect -f '{{.Config.Image}}' "$DC")
reader_read() { # sam attr -> prints the "attr: value" line if the discovery identity can read it, else nothing
  docker run --rm -i --network "$NET" --add-host "$HOST:$IP" --read-only --tmpfs /tmp:rw,size=16m,mode=1777 \
    --tmpfs /run/samba:rw,size=4m --tmpfs /var/lib/samba:rw,size=16m --tmpfs /var/cache/samba:rw,size=4m \
    --cap-drop ALL --security-opt no-new-privileges -e HOME=/tmp \
    --mount "type=bind,source=$PW_FILE,target=/run/idv/password,readonly" \
    --mount "type=bind,source=$CRED/ca.pem,target=/run/idv/ca.pem,readonly" --entrypoint sh \
    "$IMG" -s <<EOF 2>/dev/null | grep -i "^$2:" || true
set -u; umask 077
printf '[global]\n  realm = LAB.IDENTIVYR.TEST\n  workgroup = IDVLAB\n  client ldap sasl wrapping = seal\n  tls cafile = /run/idv/ca.pem\n  tls verify peer = ca_only\n' > /tmp/smb.conf
printf 'username = $READER_SAM\ndomain = IDVLAB\npassword = %s\n' "\$(cat /run/idv/password)" > /tmp/auth
ldbsearch -H ldaps://$HOST --configfile=/tmp/smb.conf -A /tmp/auth -b "$OU" -s sub "(sAMAccountName=$1)" $2
EOF
}
denied_read=$(reader_read cl.denied accountExpires)
normal_read=$(reader_read cl.normal accountExpires)
[ -z "$denied_read" ] || { echo "FAIL: the ACL did not deny accountExpires on cl.denied (reader read: $denied_read)"; exit 1; }
[ -n "$normal_read" ] || { echo "FAIL: the discovery identity cannot read accountExpires on cl.normal (ACL too broad)"; exit 1; }
echo "deny verified: the discovery identity cannot read accountExpires on cl.denied, but can on cl.normal"

# ---- ground truth from the DC itself (as the provisioning identity) ------------------------------------
TRUTH="$WORK/truth.tsv"; : > "$TRUTH"
for u in cl.normal cl.neverexp cl.mustchg cl.acctexp cl.denied; do
  v=$(dc ldbsearch -H "$SAM" -b "$OU" -s sub "(sAMAccountName=$u)" pwdLastSet accountExpires msDS-UserPasswordExpiryTimeComputed 2>/dev/null)
  printf '%s\tuser\t%s\t%s\t%s\t-\n' "$u" \
    "$(echo "$v"|sed -n 's/^pwdLastSet: //p'|head -1)" "$(echo "$v"|sed -n 's/^accountExpires: //p'|head -1)" \
    "$(echo "$v"|sed -n 's/^msDS-UserPasswordExpiryTimeComputed: //p'|head -1)" >> "$TRUTH"
done
for c in CL-NEWPC CL-USEDPC; do
  v=$(dc ldbsearch -H "$SAM" -b "$OU" -s sub "(sAMAccountName=$c\$)" pwdLastSet accountExpires msDS-UserPasswordExpiryTimeComputed lastLogonTimestamp 2>/dev/null)
  printf '%s$\tcomputer\t%s\t%s\t%s\t%s\n' "$c" \
    "$(echo "$v"|sed -n 's/^pwdLastSet: //p'|head -1)" "$(echo "$v"|sed -n 's/^accountExpires: //p'|head -1)" \
    "$(echo "$v"|sed -n 's/^msDS-UserPasswordExpiryTimeComputed: //p'|head -1)" "$(echo "$v"|sed -n 's/^lastLogonTimestamp: //p'|head -1)" >> "$TRUTH"
done

# ---- run the real connector + projection + reader ------------------------------------------------------
sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true
echo "$IP $HOST" >> /etc/hosts
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"; export PATH="$JAVA_HOME/bin:$PATH"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS || true
CP="$(bash "$HERE/lab-classpath.sh")"
OU_LC=$(echo "$OU" | tr 'A-Z' 'a-z')
cd "$REPO/backend/apps/core-app"
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.directory.CredentialsDirectoryReal \
  "$HOST" "$USER" "$CRED/ca.pem" "$OU_LC" "$SID" "$PW_FILE" > "$WORK/report.tsv" 2> "$WORK/report.err"

# ---- compare: exact ISO dates, both directions, hard assertions, negative control ----------------------
RESULT="$HERE/directory-real.txt"
python3 -I - "$WORK/report.tsv" "$TRUTH" "$RESULT" "$USED_FT" <<'PY'
import sys, datetime
report_path, truth_path, out_path, used_ft = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
EPOCH = datetime.datetime(1601,1,1,tzinfo=datetime.timezone.utc)
NEVER = 0x7FFFFFFFFFFFFFFF
def ft_dt(v):  # FILETIME (100ns ticks) -> datetime (microsecond precision)
    return EPOCH + datetime.timedelta(microseconds=v//10)
def parse_iso(s):
    s = s[:-1] if s.endswith("Z") else s
    if "." in s:  # trim fractional to 6 digits (microseconds)
        head, frac = s.split("."); s = head + "." + (frac[:6].ljust(6,"0"))
    return datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc)
def close(a, b):  # within 2 seconds (tolerates 100ns->us rounding; catches an hour/year error)
    return abs((a-b).total_seconds()) < 2

rows = {}
for ln in open(report_path):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 8: rows[p[0].lower()] = p   # sam -> [sam,type,changed,pwexp,acctexp,persistent,existence,lastsign]
truth = {}
for ln in open(truth_path):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 6: truth[p[0].lower()] = p  # sam -> [sam,type,pwdLastSet,accountExpires,msdsComputed,lastLogon]

log = []
def expect_date(field_val, ft):
    """field_val is the report's token; ft is the DC FILETIME string. Return (ok, detail)."""
    d = ft_dt(int(ft))
    raw = field_val.split(":",1)[1] if field_val.startswith(("expires:","expired:")) else field_val
    try:
        return (close(parse_iso(raw), d), f"report={field_val} dc={d.isoformat()}")
    except ValueError:
        return (False, f"report={field_val} is not a date; dc={d.isoformat()}")

ok = True
# FORWARD: every report row's dates equal the DC's own values
for sam, t in truth.items():
    r = rows.get(sam)
    if not r:
        if sam == "cl.denied": pass
        ok = False; log.append(f"MISSING in report: {sam}"); continue
for sam, r in rows.items():
    t = truth.get(sam)
    if not t: ok=False; log.append(f"only in report (not in DC): {sam}"); continue
    pwdLastSet, accountExpires, msds, lastLogon = int(t[2]), int(t[3]), int(t[4]), (int(t[5]) if t[5] not in ("-","") else None)
    msgs = []
    # changed_at: ISO of pwdLastSet, or change-at-next-sign-in when pwdLastSet==0
    if pwdLastSet == 0:
        if r[2] != "change-at-next-sign-in": ok=False; msgs.append(f"changed_at {r[2]} != change-at-next-sign-in")
        else: msgs.append("changed_at=change-at-next-sign-in OK")
    else:
        good,d = expect_date(r[2], str(pwdLastSet)); msgs.append("changed "+("OK" if good else "WRONG "+d)); ok = ok and good
    # password_expiry from msDS computed: NEVER->no-expiry, 0->change-at-next-sign-in, else date
    if msds == NEVER:
        if r[3] != "no-expiry": ok=False; msgs.append(f"password_expiry {r[3]} != no-expiry")
        else: msgs.append("password_expiry=no-expiry OK")
    elif msds == 0:
        if r[3] != "change-at-next-sign-in": ok=False; msgs.append(f"password_expiry {r[3]} != change-at-next-sign-in")
        else: msgs.append("password_expiry=change-at-next-sign-in OK")
    else:
        good,d = expect_date(r[3], str(msds)); msgs.append("pwexp "+("OK" if good else "WRONG "+d)); ok = ok and good
    # account_expiry: cl.denied is denied -> not-observed; else 0/NEVER->no-expiry, else date
    if sam == "cl.denied":
        if r[4] != "not-observed": ok=False; msgs.append(f"DENIED account_expiry {r[4]} != not-observed")
        else: msgs.append("account_expiry=not-observed (denied) OK")
    elif accountExpires in (0, NEVER):
        if r[4] != "no-expiry": ok=False; msgs.append(f"account_expiry {r[4]} != no-expiry")
        else: msgs.append("account_expiry=no-expiry OK")
    else:
        good,d = expect_date(r[4], str(accountExpires)); msgs.append("acctexp "+("OK" if good else "WRONG "+d)); ok = ok and good
    # last_sign_in (computers): never-used -> never; used -> ISO of lastLogonTimestamp
    if t[1] == "computer":
        if lastLogon in (None, 0):
            if r[7] != "never": ok=False; msgs.append(f"last_sign_in {r[7]} != never")
            else: msgs.append("last_sign_in=never OK")
        else:
            good,d = expect_date(r[7], str(lastLogon)); msgs.append("lastsign "+("OK" if good else "WRONG "+d)); ok = ok and good
    log.append(f"{sam} [{t[1]}]: " + "; ".join(msgs))

# REVERSE: every DC account appears in the report
for sam in truth:
    if sam not in rows: ok=False; log.append(f"only in DC (missing from report): {sam}")

# NEGATIVE CONTROL: shift cl.normal's pwdLastSet by one hour and confirm the comparison would catch it
t = truth["cl.normal"]; shifted = int(t[2]) + 36000000000  # +1 hour in 100ns ticks
good,_ = expect_date(rows["cl.normal"][2], str(shifted))
neg_ok = (good is False)
log.append(f"negative control: a +1h shift of changed_at is {'CAUGHT' if neg_ok else 'NOT caught'}")
ok = ok and neg_ok

with open(out_path,"w") as o:
    o.write("# credentials-report vs the Active Directory domain controller's own account dates (FILETIME -> ISO)\n")
    o.write("# real ActiveDirectoryConnector (collect-account-dates=true) -> real projection/loader -> CredentialsDirectory reader\n")
    o.write("# NOTE: the laboratory drives the connector and the reader directly; it does NOT run the discover or\n")
    o.write("#       credentials-report CLI commands. Dates are compared to the second, both directions.\n\n")
    o.write("## report rows (sam  type  changed_at  password_expiry  account_expiry  persistent  existence  last_sign_in)\n")
    for ln in open(report_path): o.write("  "+ln)
    o.write("\n## comparison with the controller\n")
    for l in log: o.write(l+"\n")
    o.write("RESULT: " + ("every date matches the controller to the second, both directions; the denied attribute reads not-observed; a one-hour shift is caught.\n" if ok else "DISAGREEMENT (see above).\n"))
print("\n".join(log))
sys.exit(0 if ok else 1)
PY
echo "=== wrote $RESULT ==="
tail -6 "$RESULT"
