# Rule packs

`guardio-rules.txt` is the signed rule pack every Guardio server downloads. `guardio-rules.txt.sig` is its
detached Ed25519 signature (Base64). Do not edit either by hand and do not let git change line endings
(`.gitattributes` marks this folder `-text`).

Publishing a new pack:

1. Edit `guardio-rules.txt` and raise the `version:` number. A server ignores a pack whose version is not higher
   than the one it already has.
2. Sign it with the private key kept outside the repository:
   `java -cp guardio.jar com.fizz.pluginguard.RulePackTool sign <path-to>/rulepack-signing.key docs/rules/guardio-rules.txt`
3. Commit both files together and push. Servers pick the pack up on their next boot (checked at most every 30 minutes).

Rule lines: `entry:<path fragment>`, `file:<exact entry file name>`, `content:<string>`, `sha256:<hex>` (whole jar),
`sha1:<hex>` (whole jar), `#` comments. Rules shorter than 4 (entry), 3 (file) or 6 (content) characters are
dropped by the loader so a typo cannot flag every jar.

New key pair (only if the key is lost or leaked; needs a new jar release, since the public key is built in):
`RulePackTool keygen <dir>`, then put the printed public key into `RulePack.PUBLIC_KEY_B64`.
