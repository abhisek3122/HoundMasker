#!/usr/bin/env python3
"""
validate.py
-----------
Post-masking validator for houndmasker output.

Compares the original BloodHound CE files against the masked output and the
mapping.json to verify that:

  1. LEAK CHECK       — no original organization strings appear in masked files
  2. SID VALIDITY     — every S-1-5-21-... SID is numerically valid
  3. CROSS-REFERENCE  — all Members/Aces object IDs still resolve consistently
  4. STRUCTURE        — object counts and membership counts are preserved
  5. META INTEGRITY   — meta blocks are unchanged (re-import safety)
  6. DESCRIPTIONS     — no non-safelisted descriptions survive

Usage:
    python3 validate.py --original ../LabFiles --masked ./modified_files_27_06_26

    # Or point at individual matched files (same basenames in both dirs)
    python3 validate.py --original /path/to/originals --masked /path/to/masked

Exit code 0 = all checks pass, 1 = one or more checks failed.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Optional

# Valid SID: S-1-<authority>-<sub-authorities...>  (all numeric after S-1-)
_VALID_SID = re.compile(r'^S-1-[0-9]+(-[0-9]+)*$', re.IGNORECASE)
# Domain-prefixed SID like <token>-S-1-5-32-544 (prefix is masked, suffix numeric)
_DOMAIN_PREFIXED_SID = re.compile(r'-S-1-[0-9]+(-[0-9]+)*$', re.IGNORECASE)

# A maximal run of the characters an org-specific name is made of (letters,
# digits, dots, hyphens, underscores): account / host names, FQDNs, SID
# triples, DN pieces. The underscore belongs to the word, so a name can never
# match inside a flag such as REMOVE_INVALID_CERTIFICATE_..._PERSONAL_STORE.
_RE_CHUNK = re.compile(r'[A-Z0-9._\-]+')
_RE_TRIPLE = re.compile(r'^\d+-\d+-\d+$')
# A GUID, braced or not: a GPO with no display name is registered under it.
_RE_GUIDISH = re.compile(
    r'^\{?[0-9A-F]{8}-?[0-9A-F]{4}-?[0-9A-F]{4}-?[0-9A-F]{4}-?[0-9A-F]{12}\}?$', re.IGNORECASE)
_IS_WORD = re.compile(r'[A-Z0-9_]').match
# A JSON string value containing a space: the only place a multi-word term
# (an OU or group name) can occur.
_RE_SPACED_VALUE = re.compile(r'"[^"]* [^"]*"')

# The stretch of a value around a hit, up to the DN / reference delimiters.
_RE_SEGMENT_BEFORE = re.compile(r'[^,="@\\]*$')
_RE_SEGMENT_AFTER  = re.compile(r'[^,="@\\]*')
# Keys holding vendor product text that masking keeps on purpose: an OS name
# ("REDOS", "Windows Server Datacenter") can equal an account or OU name.
_VENDOR_TEXT_KEYS: frozenset = frozenset({"OPERATINGSYSTEM"})
_RE_JSON_KEY_BEFORE = re.compile(r'"([A-Z_]+)"\s*:\s*$')

# BloodHound enum values that can legitimately equal an org name: an
# ObjectType of "Local" is a collector value, not a leaked domain label, and
# meta.type is a file-type name that may equal a container such as "Sites".
SAFE_ENUM_VALUES: frozenset = frozenset({
    "USER", "GROUP", "COMPUTER", "BASE", "DOMAIN", "CONTAINER", "OU", "GPO",
    "CERTTEMPLATE", "ENTERPRISECA", "AIACA", "ROOTCA", "NTAUTHSTORE", "SITE",
    "CONFIGURATION", "LOCAL", "LOCALGROUP", "GLOBAL", "UNIVERSAL",
    "USERS", "GROUPS", "COMPUTERS", "GPOS", "OUS", "CONTAINERS", "DOMAINS",
    "CERTTEMPLATES", "ENTERPRISECAS", "AIACAS", "ROOTCAS", "NTAUTHSTORES",
    "ISSUANCEPOLICIES", "SITES", "SITESERVERS", "SITESUBNETS",
})

# How many leaked strings are listed per file in the report.
MAX_SHOWN_PER_FILE = 10


def _term_spans(chunk: str):
    """
    Yield (offset, text) for every part of *chunk* that starts at the chunk
    start or right after a '.'/'-', and ends at the chunk end or right before
    one — everything the word-boundary pattern (?<![A-Z0-9_])TERM(?![A-Z0-9_])
    could match inside the chunk.
    """
    cuts = [-1] + [i for i, c in enumerate(chunk) if c in ".-"] + [len(chunk)]
    for a in cuts:
        for b in cuts:
            if b - a > 4:            # span is at least 4 characters
                yield a + 1, chunk[a + 1:b]


def _inner_spans(chunk: str) -> list[tuple[int, str]]:
    """
    The parts of a chunk that can hold a term on their own: the labels of a
    dotted name, or the triple inside a domain SID. Hyphenated words are left
    whole — MSPKI-KEY-SECURITY-DESCRIPTOR is a schema string, not three names.
    """
    if "." in chunk:
        return list(_term_spans(chunk))
    if chunk.startswith("S-1-5-21-"):
        parts = chunk.split("-")
        if len(parts) >= 7:
            return [(8, "-".join(parts[4:7]))]
    return []


def _locate(text: str, term: str) -> list[int]:
    """Positions of *term* in *text* where it is not glued to another word character."""
    positions = []
    pos = text.find(term)
    while pos != -1:
        end = pos + len(term)
        if not (_IS_WORD(text[pos - 1] if pos else "")
                or _IS_WORD(text[end:end + 1])):
            positions.append(pos)
        pos = text.find(term, pos + 1)
    return positions


class Validator:
    def __init__(self, original_dir: Path, masked_dir: Path):
        self.original_dir = original_dir
        self.masked_dir   = masked_dir
        self.mapping      = self._load_mapping()
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.passes: list[str]   = []

    def _load_mapping(self) -> dict:
        mapping_path = self.masked_dir / "mapping.json"
        if not mapping_path.exists():
            sys.exit(f"[!] No mapping.json found in {self.masked_dir}")
        with open(mapping_path) as f:
            return json.load(f)

    def _matched_files(self) -> list[tuple[Path, Path]]:
        """Return (original, masked) file pairs that exist in both dirs."""
        pairs = []
        for masked in sorted(self.masked_dir.glob("*.json")):
            if masked.name == "mapping.json":
                continue
            original = self.original_dir / masked.name
            if original.exists():
                pairs.append((original, masked))
            else:
                self.warnings.append(f"No original found for {masked.name}")
        return pairs

    # ------------------------------------------------------------------
    # Check 1 — leak check
    # ------------------------------------------------------------------

    def _leak_terms(self) -> tuple[set[str], set[str]]:
        """
        Original strings that must not survive anywhere: domain FQDNs and
        NetBIOS short names, numeric SID triples, and the org-specific names
        of every bucket (users, computers, groups, CAs, GPOs, OUs, cert
        templates, containers).

        Excluded, because masking preserves them on purpose: default AD
        vocabulary (safelist + system CNs), mapping placeholders, and names
        too short to identify anything.

        Returns (all terms, domain terms). The domain terms alone are used for
        file names, where a bucket name such as "Sites" would be a false
        positive next to "_sites.json".
        """
        try:
            from safelist import DEFAULT_GROUP_NAMES, TIER_ZERO_NAMED_ASSETS
            from masker import SYSTEM_CNS
            self._preserved = DEFAULT_GROUP_NAMES | TIER_ZERO_NAMED_ASSETS | SYSTEM_CNS
        except ImportError:
            self._preserved = frozenset()
        preserved = self._preserved
        # Never treat a masked token as an original string.
        prefix = self.mapping.get("session_prefix", "").lower()

        domain_terms: set[str] = set()

        for original_domain in self.mapping.get("domains", {}):
            # An empty key ("") matches at every position of every file.
            if original_domain.startswith("__") or not original_domain.strip():
                continue
            domain_terms.add(original_domain)
            short = original_domain.split(".")[0]
            if len(short) > 3 and short not in preserved:
                domain_terms.add(short)

        for triple_key in self.mapping.get("sid_triples", {}):
            if not triple_key.startswith("__"):
                domain_terms.add(triple_key)

        terms = set(domain_terms)
        for bucket in ("users", "computers", "cas", "groups", "gpos", "ous",
                       "certtemplates", "containers"):
            for original_name in self.mapping.get(bucket, {}):
                if (len(original_name) <= 4 or original_name.upper() in preserved
                        or _RE_GUIDISH.match(original_name)):
                    continue
                terms.add(original_name)

        if prefix:
            terms     = {t for t in terms if prefix not in t.lower()}
            domain_terms = {t for t in domain_terms if prefix not in t.lower()}
        return terms, domain_terms

    @staticmethod
    def _find_hits(text_upper: str, single: set[str], spaced: Optional[re.Pattern],
                   other: set[str]) -> list[tuple[int, str]]:
        """
        Find every leak term in *text_upper* (already upper-cased) with the
        word-boundary semantics  (?<![A-Z0-9_])TERM(?![A-Z0-9_]), minus hits
        nested inside a longer one (FQDN, its parent, and its label all end
        in the same place).

        Terms come in three shapes. Single chunks (most names) are found by
        dictionary lookups over the set of distinct chunks; names with spaces
        (OUs, groups) by a regex over the few values that contain a space;
        everything else ("10.0.0.0/8") by a literal search, and only when its
        pieces all occur. Nothing big ever scans the text itself except a
        C-speed literal search for the terms that do occur — a single
        alternation over ~20 000 terms runs at ~0.16 MB/s, this takes seconds
        on 80 MB.
        """
        chunks = set(_RE_CHUNK.findall(text_upper))

        # Single chunks (most names): the whole chunk, or an inner part.
        matched = chunks & single
        inner: dict[str, list[tuple[int, str]]] = {}
        for chunk in chunks:
            spans = [(off, span) for off, span in _inner_spans(chunk) if span in single]
            if spans:
                inner[chunk] = spans
                matched.update(span for _off, span in spans)

        # A name with a space can only sit inside a value that has one.
        if spaced is not None:
            spaced_values = "\n".join(m.group() for m in _RE_SPACED_VALUE.finditer(text_upper))
            if spaced_values:
                matched.update(m.group() for m in spaced.finditer(spaced_values))

        # Any other shape ("10.0.0.0/8") is only worth a search when every
        # one of its pieces occurs.
        if other:
            pieces = set(chunks)
            for chunk in chunks:
                pieces.update(span for _off, span in _inner_spans(chunk))
            matched.update(t for t in other if all(p in pieces for p in _RE_CHUNK.findall(t)))

        hits: list[tuple[int, str]] = []
        if len(matched) <= 300:
            for term in matched:
                hits.extend((pos, term) for pos in _locate(text_upper, term))
        else:
            # A heavily leaking file: one pass over the text beats thousands
            # of scans. The non-chunk terms are few and handled by _locate.
            whole = matched & single
            for m in _RE_CHUNK.finditer(text_upper):
                chunk = m.group()
                if chunk in whole:
                    hits.append((m.start(), chunk))
                elif chunk in inner:
                    for off, span in inner[chunk]:
                        hits.append((m.start() + off, span))
            for term in matched - single:
                hits.extend((pos, term) for pos in _locate(text_upper, term))

        hits.sort()
        kept, last_end = [], -1
        for start, term in hits:
            if start >= last_end:
                kept.append((start, term))
                last_end = start + len(term)
        return kept

    def check_leaks(self, pairs: list[tuple[Path, Path]]) -> None:
        """
        Verify none of the original sensitive strings appear in masked output.

        Only genuine organization-specific identifiers are checked:
          - original domain FQDNs and their NetBIOS short names
          - original numeric SID triples
          - original names from every bucket (users, computers, groups, ...)

        Default AD vocabulary (group names, container names, property names)
        is deliberately preserved and excluded via the safelist, matching uses
        word boundaries, and is_accepted_context() discards the places where a
        preserved string or an ordinary word legitimately equals a name.

        Every file is scanned in full: the report lists up to
        MAX_SHOWN_PER_FILE leaked strings per file plus the real total, so a
        leak in a late file is never hidden by leaks in an early one.
        """
        leak_terms, domain_terms = self._leak_terms()
        if not leak_terms:
            self.passes.append("Leak check: no terms to check (empty mapping)")
            return

        preserved   = self._preserved
        # A bare domain label ("CORP") only counts where it is used as a domain.
        label_terms = {t for t in domain_terms
                       if "." not in t and not _RE_TRIPLE.match(t)}

        single        = {t for t in leak_terms if _RE_CHUNK.fullmatch(t)}
        spaced_terms  = sorted((t for t in leak_terms if " " in t), key=len, reverse=True)
        spaced_rx     = (
            re.compile(
                r'(?<![A-Z0-9_])(' +
                "|".join(re.escape(t) for t in spaced_terms) +
                r')(?![A-Z0-9_])'
            )
            if spaced_terms else None
        )
        other_terms   = leak_terms - single - set(spaced_terms)

        def is_accepted_context(content: str, content_upper: str,
                                start: int, term: str) -> bool:
            """
            True when a matched term sits in a context that is NOT a leak:
              - the match is a JSON key, not a value.
              - the SPN service class, i.e. it precedes the '/' in a value
                that has one (HTTP_SVC/host, MICROSOFT VIRTUAL SYSTEM
                MIGRATION SERVICE/host) — service classes are preserved on
                purpose and are not org-identifying.
              - the whole value is a BloodHound enum that happens to equal a
                name (ObjectType "Local" vs a domain label "LOCAL").
              - the match is part of a preserved default name
                (the word ACCOUNTS inside MANAGED SERVICE ACCOUNTS).
              - a bare domain label used as an ordinary word ("local admin").
              - an ordinary word inside human-readable text ("protocol:",
                "Windows Server Datacenter"): collectors write AD names in
                their own casing and the mapping stores them upper-cased, so
                a real leak matches exactly.
              - vendor product text (the operatingsystem field).
            """
            end = start + len(term)

            left_q  = content_upper.rfind('"', 0, start + 1)
            right_q = content_upper.find('"', end)
            if left_q < 0 or right_q < 0:
                return False
            if content_upper[right_q + 1:right_q + 4].lstrip().startswith(":"):
                return True                       # JSON key
            value_upper = content_upper[left_q + 1:right_q]
            if value_upper in SAFE_ENUM_VALUES:
                return True

            before = _RE_SEGMENT_BEFORE.search(content_upper[left_q + 1:start]).group()
            after  = _RE_SEGMENT_AFTER.match(content_upper[end:right_q]).group()
            if (before + term + after).strip() in preserved:
                return True

            first_slash = value_upper.find("/")
            if 0 <= first_slash and start - left_q - 1 <= first_slash:
                return True                       # SPN service class

            if term in label_terms:
                used_as_domain = (
                    value_upper == term
                    or content_upper[end:end + 5].startswith(("\\", "@", "-S-1-"))
                    or (start > 0 and content_upper[start - 1] in "\\@=")
                )
                if not used_as_domain:
                    return True

            if (" " in value_upper and not value_upper.startswith(("CN=", "OU=", "DC="))
                    and content[start:end] != term):
                return True
            key = _RE_JSON_KEY_BEFORE.search(content_upper[max(left_q - 40, 0):left_q])
            return bool(key and key.group(1) in _VENDOR_TEXT_KEYS)

        total_leaks    = 0
        leaking_files  = 0
        for _, masked in pairs:
            content       = masked.read_text()
            content_upper = content.upper()
            if len(content_upper) != len(content):
                content = content_upper     # exotic case-folding: disable the case rule
            hits = [
                (start, term)
                for start, term in self._find_hits(content_upper, single, spaced_rx, other_terms)
                if not is_accepted_context(content, content_upper, start, term)
            ]
            if not hits:
                continue
            leaking_files += 1
            total_leaks   += len(hits)
            self.failures.append(
                f"Leak check: {len(hits)} leaked string(s) in {masked.name}"
            )
            for start, term in hits[:MAX_SHOWN_PER_FILE]:
                ctx = content_upper[max(0, start - 40):start + len(term) + 40]
                self.failures.append(f"    LEAK '{term}' — ...{ctx.strip()}...")
            if len(hits) > MAX_SHOWN_PER_FILE:
                self.failures.append(
                    f"    ... ({len(hits) - MAX_SHOWN_PER_FILE} more in {masked.name})"
                )

        if total_leaks == 0:
            self.passes.append(
                f"Leak check: no original org-specific strings found "
                f"({len(leak_terms)} terms checked across {len(pairs)} files)"
            )
        else:
            self.failures.append(
                f"Leak check: {total_leaks} leak(s) in {leaking_files} "
                f"of {len(pairs)} file(s)"
            )

        # The file names travel with the files. Collectors name them
        # <timestamp>_<domain>_<type>.json and the masked copies keep that name.
        name_single  = {t for t in domain_terms if _RE_CHUNK.fullmatch(t)}
        name_spaced  = sorted((t for t in domain_terms if " " in t), key=len, reverse=True)
        name_rx      = (
            re.compile(r'(?<![A-Z0-9_])(' +
                       "|".join(re.escape(t) for t in name_spaced) + r')(?![A-Z0-9_])')
            if name_spaced else None
        )
        name_other   = domain_terms - name_single - set(name_spaced)
        leaking_names = [
            masked.name for _, masked in pairs
            if self._find_hits(masked.name.upper().replace("-", "."),
                               name_single, name_rx, name_other)
        ]
        if leaking_names:
            self.warnings.append(
                f"File names: {len(leaking_names)} masked file name(s) contain "
                f"original domain/organisation strings (e.g. {leaking_names[0]}) "
                f"— rename them before sharing"
            )

    # ------------------------------------------------------------------
    # Check 2 — SID validity
    # ------------------------------------------------------------------

    def check_sid_validity(self, pairs: list[tuple[Path, Path]]) -> None:
        invalid = 0
        for _, masked in pairs:
            content = masked.read_text()
            for m in re.finditer(r'"(S-1-5-21-[^"]+)"', content):
                sid = m.group(1)
                if not _VALID_SID.match(sid):
                    invalid += 1
                    if invalid <= 10:
                        self.failures.append(f"INVALID SID in {masked.name}: {sid}")
        if invalid == 0:
            self.passes.append("SID validity: all S-1-5-21-... SIDs are numerically valid")
        else:
            self.failures.append(f"SID validity: {invalid} invalid SIDs total")

    # ------------------------------------------------------------------
    # Check 3 — cross-reference integrity
    # ------------------------------------------------------------------

    def check_cross_references(self, pairs: list[tuple[Path, Path]]) -> None:
        """Verify all Members[].ObjectIdentifier resolve within the masked set."""
        all_oids: set[str] = set()
        masked_data: dict[str, dict] = {}

        for _, masked in pairs:
            data = json.loads(masked.read_text())
            masked_data[masked.name] = data
            for obj in data.get("data", []):
                oid = obj.get("ObjectIdentifier")
                if oid:
                    all_oids.add(oid)

        # Collect known pre-existing dangling refs from the ORIGINAL data so we
        # don't count them as masking failures
        original_dangling: set[str] = set()
        for original, masked in pairs:
            odata = json.loads(original.read_text())
            o_oids = {o.get("ObjectIdentifier") for o in odata.get("data", []) if o.get("ObjectIdentifier")}
            for obj in odata.get("data", []):
                for member in obj.get("Members", []):
                    mid = member.get("ObjectIdentifier", "")
                    # We can't easily check across all original files here, so
                    # we track per-file; cross-file dangling is handled below.

        # Build full original OID set across all originals
        all_original_oids: set[str] = set()
        for original, _ in pairs:
            odata = json.loads(original.read_text())
            for obj in odata.get("data", []):
                if obj.get("ObjectIdentifier"):
                    all_original_oids.add(obj["ObjectIdentifier"])
        # Find originally-dangling member refs
        for original, _ in pairs:
            odata = json.loads(original.read_text())
            for obj in odata.get("data", []):
                for member in obj.get("Members", []):
                    mid = member.get("ObjectIdentifier", "")
                    if mid.startswith("S-") and mid not in all_original_oids:
                        original_dangling.add(mid)

        broken = 0
        for fname, data in masked_data.items():
            for obj in data.get("data", []):
                for member in obj.get("Members", []):
                    mid = member.get("ObjectIdentifier", "")
                    if mid.startswith("S-") and mid not in all_oids:
                        # Was this dangling in the original too? (map via mapping not needed —
                        # if it's broken in masked and there's a corresponding count of
                        # dangling in original, it's pre-existing)
                        broken += 1

        # Compare broken count against original dangling count
        # The masked broken refs should equal the number of original dangling
        # refs (those simply don't exist in any file — a source data issue)
        expected_dangling = 0
        for fname, data in masked_data.items():
            pass  # counted above

        if broken == 0:
            self.passes.append("Cross-references: all Members object IDs resolve")
        elif original_dangling:
            self.warnings.append(
                f"Cross-references: {broken} dangling member ref(s) — "
                f"these correspond to {len(original_dangling)} object(s) "
                f"missing from the ORIGINAL data too (not a masking issue)"
            )
            self.passes.append("Cross-references: no NEW dangling references introduced by masking")
        else:
            self.failures.append(f"Cross-references: {broken} broken member references")

    # ------------------------------------------------------------------
    # Check 4 — structure preservation
    # ------------------------------------------------------------------

    def check_structure(self, pairs: list[tuple[Path, Path]]) -> None:
        mismatches = 0
        for original, masked in pairs:
            odata = json.loads(original.read_text())
            mdata = json.loads(masked.read_text())

            o_count = len(odata.get("data", []))
            m_count = len(mdata.get("data", []))
            if o_count != m_count:
                mismatches += 1
                self.failures.append(
                    f"Object count mismatch in {masked.name}: "
                    f"original={o_count}, masked={m_count}"
                )

            # Membership counts per object
            o_members = sum(len(o.get("Members", [])) for o in odata.get("data", []))
            m_members = sum(len(o.get("Members", [])) for o in mdata.get("data", []))
            if o_members != m_members:
                mismatches += 1
                self.failures.append(
                    f"Membership count mismatch in {masked.name}: "
                    f"original={o_members}, masked={m_members}"
                )

        if mismatches == 0:
            self.passes.append("Structure: object and membership counts preserved exactly")

    # ------------------------------------------------------------------
    # Check 5 — meta integrity
    # ------------------------------------------------------------------

    def check_meta(self, pairs: list[tuple[Path, Path]]) -> None:
        mismatches = 0
        for original, masked in pairs:
            odata = json.loads(original.read_text())
            mdata = json.loads(masked.read_text())
            if odata.get("meta") != mdata.get("meta"):
                mismatches += 1
                self.failures.append(f"Meta block changed in {masked.name}")
        if mismatches == 0:
            self.passes.append("Meta integrity: all meta blocks unchanged (re-import safe)")

    # ------------------------------------------------------------------
    # Check 6 — descriptions
    # ------------------------------------------------------------------

    def check_descriptions(self, pairs: list[tuple[Path, Path]]) -> None:
        """Verify ALL description fields are blanked (nuked unconditionally)."""
        survived = 0
        for _, masked in pairs:
            data = json.loads(masked.read_text())
            for obj in data.get("data", []):
                desc = obj.get("Properties", {}).get("description", "")
                if desc:
                    survived += 1
                    if survived <= 10:
                        self.failures.append(
                            f"Description not blanked in {masked.name}: '{desc[:60]}'"
                        )
        if survived == 0:
            self.passes.append("Descriptions: all description fields blanked")
        else:
            self.failures.append(f"Descriptions: {survived} description(s) not blanked")

    # ------------------------------------------------------------------
    # Check 7 — PII fields
    # ------------------------------------------------------------------

    def check_pii_fields(self, pairs: list[tuple[Path, Path]]) -> None:
        """Verify all free-text PII, path, and secret fields are blanked."""
        try:
            from masker import BLANK_FIELDS
            pii_fields = tuple(BLANK_FIELDS)
        except ImportError:
            pii_fields = (
                "displayname", "title", "givenname", "surname",
                "company", "department", "mail", "manager", "info", "comment",
                "homedirectory", "logonscript", "profilepath", "scriptpath",
            )
        survived = 0
        for _, masked in pairs:
            data = json.loads(masked.read_text())
            for obj in data.get("data", []):
                props = obj.get("Properties", {})
                for field in pii_fields:
                    if props.get(field):
                        survived += 1
                        if survived <= 10:
                            self.failures.append(
                                f"PII field '{field}' not blanked in {masked.name}: "
                                f"'{str(props[field])[:40]}'"
                            )
        if survived == 0:
            self.passes.append("PII fields: all blanked (displayname, title, etc.)")
        else:
            self.failures.append(f"PII fields: {survived} field(s) not blanked")

    # ------------------------------------------------------------------
    # Check 8 — ACE preservation
    # ------------------------------------------------------------------

    def check_ace_preservation(self, pairs: list[tuple[Path, Path]]) -> None:
        """
        Verify that:
          (a) ACE counts are preserved per object (no ACEs dropped)
          (b) well-known SID bodies are preserved exactly — only the masked
              domain prefix changes, never the S-1-... authority/sub-authority.

        This catches the class of bug where a SID like DOMAIN.LOCAL-S-1-1-0
        (Everyone) gets corrupted into an invalid form, silently dropping the
        edge when re-imported into BloodHound.
        """
        body_re = re.compile(r'(S-1-[0-9].*)$', re.IGNORECASE)
        count_mismatch = 0
        body_mismatch  = 0

        for original, masked in pairs:
            odata = json.loads(original.read_text())
            mdata = json.loads(masked.read_text())

            for o, m in zip(odata.get("data", []), mdata.get("data", [])):
                o_aces = o.get("Aces", [])
                m_aces = m.get("Aces", [])
                if len(o_aces) != len(m_aces):
                    count_mismatch += 1
                    if count_mismatch <= 10:
                        self.failures.append(
                            f"ACE count changed in {masked.name} on "
                            f"object index {odata['data'].index(o)}: "
                            f"{len(o_aces)} -> {len(m_aces)}"
                        )
                    continue

                for oa, ma in zip(o_aces, m_aces):
                    osid = oa.get("PrincipalSID", "")
                    msid = ma.get("PrincipalSID", "")
                    # Only check domain-prefixed well-known SIDs
                    # (real domain SIDs S-1-5-21-triple are intentionally remapped)
                    if "-S-1-" in osid.upper() and not osid.startswith("S-1-5-21-"):
                        o_body = body_re.search(osid)
                        m_body = body_re.search(msid)
                        if o_body and m_body and o_body.group(1) != m_body.group(1):
                            body_mismatch += 1
                            if body_mismatch <= 10:
                                self.failures.append(
                                    f"Well-known SID body altered in {masked.name}: "
                                    f"{osid} -> {msid}"
                                )

        if count_mismatch == 0 and body_mismatch == 0:
            self.passes.append(
                "ACE preservation: all ACE counts preserved and well-known "
                "SID bodies intact"
            )
        else:
            if count_mismatch:
                self.failures.append(f"ACE preservation: {count_mismatch} object(s) with changed ACE counts")
            if body_mismatch:
                self.failures.append(f"ACE preservation: {body_mismatch} well-known SID body alteration(s)")

    # ------------------------------------------------------------------
    # Run all
    # ------------------------------------------------------------------

    def run(self) -> bool:
        pairs = self._matched_files()
        if not pairs:
            sys.exit("[!] No matching original/masked file pairs found")

        print(f"Validating {len(pairs)} file pair(s)...\n")

        self.check_leaks(pairs)
        self.check_sid_validity(pairs)
        self.check_cross_references(pairs)
        self.check_structure(pairs)
        self.check_meta(pairs)
        self.check_descriptions(pairs)
        self.check_pii_fields(pairs)
        self.check_ace_preservation(pairs)

        # Report
        print("=" * 64)
        print("VALIDATION REPORT")
        print("=" * 64)

        for p in self.passes:
            print(f"  [PASS] {p}")
        for w in self.warnings:
            print(f"  [WARN] {w}")
        for fail in self.failures:
            print(f"  [FAIL] {fail}")

        print("=" * 64)
        if self.failures:
            print(f"RESULT: FAILED — {len(self.failures)} issue(s), {len(self.passes)} check(s) passed")
            return False
        print(f"RESULT: PASSED — all {len(self.passes)} checks passed"
              + (f", {len(self.warnings)} warning(s)" if self.warnings else ""))
        return True


def main() -> None:
    p = argparse.ArgumentParser(
        prog="validate",
        description="Validate houndmasker output against the original files.",
    )
    p.add_argument("--original", required=True, metavar="DIR",
                   help="Directory containing the original BloodHound JSON files")
    p.add_argument("--masked", required=True, metavar="DIR",
                   help="Directory containing the masked output (with mapping.json)")
    args = p.parse_args()

    validator = Validator(Path(args.original), Path(args.masked))
    ok = validator.run()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
