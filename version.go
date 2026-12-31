package redact

// RuleSetVersion is the semantic version of the compiled rule set.
//
// Versioning conventions:
//   - Major bump: rule removal or replacement pattern narrowing (potential data-leak regression)
//   - Minor bump: new rules added (more patterns detected)
//   - Patch bump: regex refinement that does not remove or narrow existing coverage
//
// Version history:
//
//	1.0.0 — baseline: 40 rules (31 secrets + 5 PII + 4 paths) migrated from internal/redact
//	1.1.0 — +10 CategoryProject rules (git remotes, import paths, Docker refs, branch names, CI vars)
//	1.2.0 — FilterFn on Rule struct; awsSecretKeyFilter reduces false positives on aws_secret_key;
//	         creditCardFilter rejects UUID-fragment shaped matches; AWS keyword list tightened
//	         (removed bare "secret"/"password"/"aws") to reduce FPs in coding transcripts.
//	2.0.0 — Aligned with Yelp/detect-secrets canonical regexes (MAJOR — narrows coverage):
//	         openai_key requires T3BlbkFJ marker (was wrong "sk-(live|test|proj)-" Stripe-shaped format);
//	         github_pat requires exact {36} body (was {20,}); stripe_key requires exact {24} (was {20,})
//	         and adds rk_ restricted-key prefix; sendgrid_key requires exact {22}.{43} (was {22,}.{22,});
//	         slack_token requires numeric segments (was any alphanumeric); discord_bot_token third
//	         segment exact {27} (was {27,}); +twilio_auth_token (SK{32}); +private_key SSH2 ENCRYPTED
//	         + PuTTY-User-Key-File-2 sentinels. AWS access key prefix list intentionally remains
//	         broader than detect-secrets (covers AGPA/AIDA/AROA/AIPA/ANPA/ANVA in addition to
//	         AKIA/A3T/ASIA) — see rules.go comment for rationale.
//	2.1.0 — Added rules to close detect-secrets coverage gaps: +ABIA, +ACCA prefixes on
//	         aws_access_key (SSO user/role credentials we previously missed);
//	         +slack_webhook_url (incoming-webhook URL form); +basic_auth_uri (RFC 3986
//	         URI-form user:pass@host). JWT regex extended to accept unsigned (2-segment)
//	         JWTs. Imported 220+ verbatim test cases from detect-secrets/tests/plugins/
//	         into the YAML fixture corpus (317 total cases, 89% TP match rate vs
//	         detect-secrets; 11% are documented intentional broader-coverage deviations).
//	2.1.1 — Bugfix release: private_key_block adds dedicated PGP PRIVATE KEY BLOCK arm
//	         (was generating wrong "BEGIN PGP PRIVATE KEY" header without the BLOCK suffix);
//	         jwt_token tightens 2-segment lower bound to {10,} to reject doc-example shapes
//	         like "eyJa.eyJb" while keeping all real unsigned JWT formats; FP corpus runner
//	         now fail-closes on unknown rule IDs; added FP boundary cases for new v2.1.0
//	         rules (slack_webhook_url, basic_auth_uri, twilio_auth_token, jwt_token).
//	2.1.2 — gitlab_agent
//	         now bounds to detect-secrets' 50–1024 range via composed {50,1000}{0,24}
//	         (was open-ended {50,}; RE2 caps single repeats at 1000), rejecting 1025+
//	         char tokens; basic_auth_uri excludes template braces { } so
//	         "https://{user}:{pass}@host" no longer matches; removed dead looksLikeFilePath
//	         helper; rule-count comments replaced by TestRules_CountByCategory; misc test
//	         comment/fixture corrections (Discord {27} mechanism, fp_/tp_ naming, fixture
//	         organization). No new rules; two minor coverage narrowings (glagent upper
//	         bound, basic_auth_uri templates).
//	2.2.0 — Added access_code rule to redact short-lived login/verification/device
//	         codes that appear in transcript text (e.g. "Access code: ABCD-1234").
//	2.2.2 — Bugfix: restore correct redaction when two home paths appear on one line
//	         without Perl lookahead (unsupported by Go regexp). Uses single-segment
//	         rules plus spaced-username companion rules and FilterFn prefix rejection.
//	3.0.0 — git_remote_https / git_remote_ssh / git_branch_output moved to Maximum-only
//	         via per-rule minimum levels; Standard no longer redacts git URLs or branch names.
//	3.1.0 — a redacted path keeps its last folder and replaces everything above it
//	         with one <PATH> placeholder, in the slash, single-dash and double-dash
//	         forms; the prefixes come from every value the session records, the
//	         project and host slugs and Windows paths included, not from the
//	         working directory alone; a slug is read by the shape of its field;
//	         the fallback slug rules fire on a machine-name-prefixed slug; titles use the same form and stored
//	         two-placeholder values converge on it.
//	3.1.1 — a location that is only the account name, recorded by a session run
//	         straight from the home folder, collapses to the placeholder in the
//	         path form and in both slug forms instead of returning the account.
//	3.1.2 — credit_card: spaces or hyphens are the only separators, so a match
//	         cannot cross a newline; Luhn validation redacts real cards in either
//	         form and keeps non-Luhn 16-digit IDs suppressed; a match that is part
//	         of a longer dash-separated identifier stays suppressed.
//	3.2.0 — rules that use the name of the key or the construct around a
//	         credential, token formats with a known prefix, and two pattern
//	         gaps.
//	         +key_name_secret (a value under a name that ends in a secret
//	         word; the name lists and the decision table for the value are in
//	         key_name_rules.go), +url_query_secret, +cookie_header,
//	         +curl_user_password (the pair becomes <USER_PASSWORD>). Each
//	         of these reports the value as its match, not the name.
//	         Detection settles its overlaps: it is
//	         dropped where another rule matches the whole value and
//	         shortened where another match covers its start or runs past its
//	         end, so no match of another rule is lost to it.
//	         +github_fine_grained_pat, +npm_token, +huggingface_token,
//	         +vercel_token, +supabase_token, +google_api_key (35 or more
//	         characters after the prefix), +openai_project_key (the body
//	         holds a run of 20 characters with no hyphen), each with a
//	         residue rule. The prefix must start a word, the body must
//	         hold a digit, and the token must not be a name of words in
//	         which digits only end a word.
//	         +authorization_token (the "token" and "Bot" schemes),
//	         +jwk_private_member.
//	         A prefix-token rule, cookie_header and jwk_private_member also
//	         match after an encoded line end in JSON-encoded text.
//	         RedactJSON applies the key-name test to object keys, replaces
//	         the private members of a JSON Web Key, reads a value under a
//	         header key as that header, and leaves the "token" of a
//	         log-probability entry alone.
//	         stripe_key matches 24 or more characters after the prefix (was
//	         exactly 24), and openai_key takes the whole part after its
//	         marker (was exactly 20 letters or digits), so a longer key no
//	         longer leaves its tail.
//	         Detect orders matches at one offset longest first.
//	3.2.1 — key_name_secret keeps a tokenizer piece (a word-boundary marker
//	         followed by letters only) in text and in RedactJSON, and ends an
//	         unquoted value at a line end, carriage return or tab encoded
//	         twice, so each line is judged alone; a value whose backslashes
//	         are literal is not cut (the rule is on twiceEncodedBreaks).
//	3.2.2 — private_key_block replaces the whole key and not its BEGIN line
//	         alone: headers, body and END line, in the forms tools print a
//	         key in, in the strings of a JSON array, and cut off at either
//	         end. It also finds ENCRYPTED keys and the private part of a PuTTY
//	         file. An END line with no key text in front of it stays.
//	3.2.3 — every rule also reads the decoded form of JSON text, so a value
//	         written with \u0040, \/ or \\ is found, and one whose member name is
//	         written that way. Escapes nested over 32 levels are refused.
//	         A match ends inside its JSON string: unix_home_path and
//	         windows_home_path stop at a quote, a token gives back the quote
//	         after it, and a home folder followed by a word and a quote or a
//	         line end is no longer left for a name of two words.
const RuleSetVersion = "3.2.3"

// Version returns the rule set version string.
// It can be called without instantiating a Redactor.
func Version() string { return RuleSetVersion }
