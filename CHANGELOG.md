# Changelog

What each version brings, newest first. A version is released when its signed tag `v<version>` is in this repository.

## 1.0.1

- **With recovery codes on, an e-mail address alone let anybody in** whose account had no codes yet: the page offered the stranger
  to make some, and signed them in. Now nothing is offered before something is proven. Codes are off unless you switched them on.
  **A door first started with 1.0.0 keeps its old steps after the update** and needs [its repair](#repair-a-door-first-started-with-100),
  also where codes are off, before they are ever switched on.
- **Whoever comes in with their passkey is in.** With recovery codes on, they were asked for a code after it, or made to make some.
  After the address the page now asks for the passkey first; the code is behind "Another way".
- **Bringing a copy back works after an update too.** What a newer version had added stood in its way, and nothing was
  brought back. The commands in INSTALL.md make a new database of the copy and put it in place of the old one only when that
  worked, so a broken copy changes nothing (#2).
- **The scan before a push reads every value of the local secrets folder**, whatever file it stands in, and says what it does
  not compare (#8). It knows the names of more secret files, `.env.production`, `id_ed25519` and `.pfx` among them (#9). The
  scanners are those of ironflow-omphalos 2.1.1, and so is the scan for human dignity.

### Repair a door first started with 1.0.0

A door reads its settings once, at its first start, so the new version alone does not repair it. Update it, then
[open the desk](INSTALL.md#the-operators-desk), sign in there, and paste this as a whole. The last line it says must be "Repaired."
or "This door is repaired already."; as long as it is not, the door is not repaired: paste it again. Everybody keeps their
passkeys and codes.
A copy made before the repair brings the old steps back: after such a copy, repair again.

```bash
(
set -eo pipefail
steps=authentication/flows/name%20and%20recovery%20code/executions
list() { kc get "$steps" -r door --format csv --noquotes --fields "$1" | tr -d '\r'; }
step() { list id,level,displayName,providerId | sed -nE "s/^([^,]+),$1,?\$/\1/p"; }
flow() { kc create "authentication/flows/$1/executions/flow" -r door -i -s alias="$2" -s type=basic-flow -s priority="$3" | tr -d '\r'; }
add() { kc create authentication/executions -r door -i -s parentFlow="$1" -s requirement="$2" -s priority="$3" -s authenticator="$4" | tr -d '\r'; }
ask() { kc update "$steps" -r door -b "{\"id\":\"$(step "$1")\",\"requirement\":\"$2\",\"priority\":$3}"; }
what=level,requirement,providerId,alias
good='0,REQUIRED,auth-username-form,
0,CONDITIONAL,,
1,REQUIRED,conditional-credential,no passkey yet
1,REQUIRED,,
2,ALTERNATIVE,auth-recovery-authn-code-form,
2,ALTERNATIVE,webauthn-authenticator-passwordless,'
if [ "$(list $what)" = "$good" ]; then echo "This door is repaired already."; exit 0; fi
old=$(step '0,[^,]*,auth-recovery-authn-code-form')
if [ -z "$old" ]; then echo "Not repaired: the steps cannot be read, or they are not those of 1.0.0."; exit 1; fi
half=$(step '0,proof after the name')     # from a try that was broken off
if [ -n "$half" ]; then kc delete "authentication/executions/$half" -r door; fi
proof=$(flow name%20and%20recovery%20code 'proof after the name' 30)
condition=$(add "$proof" REQUIRED 10 conditional-credential)
kc create "authentication/executions/$condition/config" -r door -i -s alias='no passkey yet' \
  -s config.credentials=webauthn-passwordless -s config.included=false > /dev/null
choice=$(flow proof%20after%20the%20name 'code or passkey' 20)
add "$choice" ALTERNATIVE 10 auth-recovery-authn-code-form > /dev/null
add "$choice" ALTERNATIVE 20 webauthn-authenticator-passwordless > /dev/null
ask '1,code or passkey' REQUIRED 20
ask '0,proof after the name' CONDITIONAL 30
# The old step goes only when the new ones are all there.
if [ "$(list $what | grep -v '^0,REQUIRED,auth-recovery-authn-code-form')" = "$good" ]; then kc delete "authentication/executions/$old" -r door; fi
if [ "$(list $what)" = "$good" ]; then echo "Repaired."; else echo "Not repaired yet. Type these commands again."; exit 1; fi
)
```

Until you can do that, switch the codes off at the desk. Passkeys go on working, and nobody can come in with a code meanwhile:

```bash
kc update realms/door -s 'browserFlow=sign in, recovery codes false'
```

After the repair, switch them on again with the commands in [INSTALL.md](INSTALL.md#somebody-lost-their-device).

### Was your door used?

Only a door with recovery codes on could be. **The repair deletes nothing**: recovery codes, passkeys, outside accounts and
sessions that a stranger made go on working after it. So repair first, then look, then take away.

**Look.** These four commands only read, and work with the door open and at the desk. Times are UTC.

Every passkey and every list of codes, newest first:

```bash
docker compose exec -T data psql -U postgres -d door -c "select u.email, c.type, to_timestamp(c.created_date / 1000)::timestamp(0) as made,
  u.id as the_id, c.id as the_keys_id from credential c join user_entity u on u.id = c.user_id join realm r on r.id = u.realm_id
  where r.name = 'door' order by c.created_date desc"
```

What was made, removed or joined in the last seven days; older events are gone:

```bash
docker compose exec -T data psql -U postgres -d door -c "select to_timestamp(e.event_time / 1000)::timestamp(0) as at, u.email, e.type,
  coalesce(e.details_json_long_value, e.details_json)::json ->> 'credential_type' as what, e.ip_address
  from event_entity e left join user_entity u on u.id = e.user_id join realm r on r.id = e.realm_id
  where r.name = 'door' and e.type <> 'LOGIN_ERROR' order by e.event_time desc"
```

Who is signed in, since when, and from where. `offline_flag` is 1 for a session that may last 24 hours, and 0 for the usual one,
which ends after eight hours at the latest:

```bash
docker compose exec -T data psql -U postgres -d door -c "select u.email, to_timestamp(s.created_on)::timestamp(0) as since,
  to_timestamp(s.last_session_refresh)::timestamp(0) as last_used, s.offline_flag, s.data::json ->> 'ipAddress' as ip_address, u.id as the_id
  from offline_user_session s join user_entity u on u.id = s.user_id join realm r on r.id = u.realm_id
  where r.name = 'door' order by s.created_on desc"
```

Which outside accounts are joined to an account here:

```bash
docker compose exec -T data psql -U postgres -d door -c "select u.email, f.identity_provider as the_provider, f.federated_username, u.id as the_id
  from federated_identity f join user_entity u on u.id = f.user_id join realm r on r.id = u.realm_id where r.name = 'door' order by u.email"
```

**None of this says who it was.** 1.0.0 made people make codes right after their own sign-in, and that looks the same. A sign-in
that worked is not recorded, and the address may be Docker's own. So ask each person whether they made what stands there, on
that day. If they did not, a stranger was in their account: look in your applications, too, for what was done in their name.

**Take away, all in one visit to the desk.** While the door is open, a stranger who is still signed in could make another passkey
after you looked. So open the desk, which closes the door, and look once more with the four commands. Then take away what its
person does not know, a passkey or a list of codes, and an outside account:

```bash
kc delete users/THE-ID/credentials/THE-KEYS-ID -r door
kc delete users/THE-ID/federated-identity/THE-PROVIDER -r door
```

Then, before you open the door again, end the sessions, those of one person or everybody's. Both commands end the long ones, too:

```bash
kc create users/THE-ID/logout -r door
kc create realms/door/logout-all
```

An application that checks a token by itself may accept it for up to five more minutes. Your applications may also keep sessions of
their own: end those there.

## 1.0.0

The first release, a sign-in page for your applications, without passwords:

- one file that starts Keycloak and its database, both as their makers ship them, closed until you open it;
- the settings of the sign-in: a passkey, and Google where you declare it;
- its colours and words, in English and German;
- a way to run it in a closed box, for a door nobody can knock on.

Nothing in it is certified.
