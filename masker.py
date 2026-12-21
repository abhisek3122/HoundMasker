"""
masker.py
---------
Applies org-specific masking to a single BloodHound CE JSON object.

Strategy
~~~~~~~~
Org-specific data sits in *named fields*, so every known field is handled
explicitly (Properties, relationship arrays, session/registry blocks, ...).

Those handlers were written against the SharpHound CE schema. Other
collectors (RustHound-CE, BloodHound.py) emit the same data under other keys
or nesting, so once they have run a safety net walks the whole object again
and masks whatever it recognises ANYWHERE: object references (SID, DN, FQDN,
bare name), DN-shaped values, and free text (FailureReason / Error / ...).
See _safety_net.

Every substitution goes through the MappingStore so tokens are
consistent across files and runs. Masking is idempotent — an already-masked
value comes back unchanged — which is what makes the safety net, and its
end-of-run re-sweep (sweep_file), safe to apply.

SID handling
~~~~~~~~~~~~
Standard domain SID:  S-1-5-21-<A>-<B>-<C>-<RID>
  -> mask the A-B-C triple, preserve everything else.

Domain-prefixed SID:  TRAINING.LOCAL-S-1-5-32-544
  -> only mask the domain prefix; the S-1-5-XX suffix is well-known.

Compound (computer-local) SID:  S-1-5-21-<A>-<B>-<C>-<computer_rid>-<local_rid>
  -> mask A-B-C only; both trailing numbers are preserved.

SPN handling
~~~~~~~~~~~~
All SPN formats are handled:
  service/host
  service/host:port
  service/host:instance_name
  service/host/realm_or_domain
  service/host/short_name
  UUID.subdomain/host
  kadmin/changepw   <- well-known, skip

The service label is NEVER masked (it identifies the protocol).
Only the host and any domain/realm components are masked.
"""

import re
import copy
import json
from pathlib import Path
from typing import Any, Optional

from mapping import MappingStore
from safelist import (
    is_default_group,
    is_builtin_domain_prefixed_sid,
    DEFAULT_GROUP_NAMES,
    TIER_ZERO_NAMED_ASSETS,
)
from token_gen import (
    TYPE_DOMAIN, TYPE_USER, TYPE_COMPUTER, TYPE_GROUP,
    TYPE_GPO, TYPE_OU, TYPE_CA, TYPE_CERTTEMPLATE, TYPE_CONTAINER,
)

# ---------------------------------------------------------------------------
# Regex patterns compiled once
# ---------------------------------------------------------------------------

_RE_DOMAIN_SID = re.compile(
    r'^(S-1-5-21-)(\d+-\d+-\d+)((?:-\d+)*)$', re.IGNORECASE
)
_RE_DOMAIN_PREFIXED_SID = re.compile(
    # Capture the masked-able domain prefix and the ENTIRE SID body verbatim.
    # The body (e.g. "S-1-1-0", "S-1-5-11", "S-1-5-32-544") is preserved exactly
    # so the authority number is never altered.
    r'^([A-Z0-9][A-Z0-9.\-]*?\.[A-Z]{2,})-(S-1-[0-9].*)$', re.IGNORECASE
)
_RE_FQDN = re.compile(
    # Host labels may contain underscores (APP_SRV_01.corp.local).
    r'^([A-Z0-9][A-Z0-9_\-]*?)\.([A-Z0-9][A-Z0-9.\-]*\.[A-Z]{2,})$',
    re.IGNORECASE,
)
_RE_AT_DOMAIN = re.compile(
    r'^(.+?)@([A-Z0-9][A-Z0-9.\-]*\.[A-Z]{2,})$', re.IGNORECASE
)
_RE_DN_COMPONENT = re.compile(r'([A-Z]+)=([^,]+)', re.IGNORECASE)
_RE_DN_SHAPE = re.compile(r'^[A-Z]+=', re.IGNORECASE)
_RE_GUID = re.compile(
    r'^\{?[0-9A-F]{8}-?[0-9A-F]{4}-?[0-9A-F]{4}-?[0-9A-F]{4}-?[0-9A-F]{12}\}?$',
    re.IGNORECASE,
)
_RE_SPN_BASE = re.compile(r'^([^/]+)/(.+)$', re.IGNORECASE)
_RE_GPCPATH = re.compile(
    r'^(\\\\)([A-Z0-9][A-Z0-9.\-]+)(\\.*?\\)([A-Z0-9][A-Z0-9.\-]+)(\\POLICIES\\.*)?$',
    re.IGNORECASE,
)
_RE_URL_HOST = re.compile(
    r'^(https?://)([^/]+)(/.*)$', re.IGNORECASE
)
_RE_EMBEDDED_FQDN = re.compile(
    # Match dotted names where the final label is a short TLD (2-6 alpha chars).
    # This excludes .NET class names like Registry.RemoteRegistryException
    # whose final labels are long words (Exception, Strategy, etc.).
    r'(?<![A-Z0-9\-_])([A-Z0-9][A-Z0-9_\-]*(?:\.[A-Z0-9][A-Z0-9_\-]*)+\.[A-Z]{2,6})(?![A-Z0-9\-])',
    re.IGNORECASE,
)
_RE_SID_IN_TEXT = re.compile(r'S-1-5-21-\d+-\d+-\d+(?:-\d+)*')
_RE_TEXT_WORD = re.compile(r'[A-Z0-9][A-Z0-9.\-]{3,}', re.IGNORECASE)


# ---------------------------------------------------------------------------
# Fields blanked unconditionally
# ---------------------------------------------------------------------------
# Free-text, PII, path, address, and secret fields. These carry org-specific
# data with no structural value for attack-path analysis and cannot be reliably
# pattern-masked (they routinely hide passwords, usernames, share paths, and
# personal data). Every field listed here is emptied on every object.
BLANK_FIELDS: frozenset = frozenset({
    # Free-text / descriptive
    "description", "displayname", "title", "info", "comment", "notes",
    # Personal names
    "givenname", "surname",
    # Org structure / contact
    "company", "department", "manager", "managedby",
    "physicaldeliveryofficename", "location", "co", "c", "l", "st",
    "streetaddress", "postofficebox",
    # Contact numbers
    "telephonenumber", "mobile", "ipphone", "pager",
    # Mail (note: 'email' is handled separately to preserve @domain structure)
    "mail",
    # Paths (UNC and local — contain usernames, share names, folder structure)
    "homedirectory", "logonscript", "profilepath", "scriptpath",
    "homedrive", "unixhomedirectory",
    # Secrets — must never reach an LLM
    "userpassword", "unixpassword", "unicodepassword", "sfupassword",
    "ms-mcs-admpwd", "msmcs-admpwd", "mcs-admpwd",
    # SharpHound-rendered text variants
    "useraccountcontrol_text",
})


# ---------------------------------------------------------------------------
# Universal names and collector sentinels
# ---------------------------------------------------------------------------
# CN= values that are AD defaults and identical in every forest. Preserved
# verbatim inside DNs, and excluded from the validator's leak terms.
SYSTEM_CNS: frozenset = frozenset({
    "COMPUTERS", "USERS", "SYSTEM", "BUILTIN", "INFRASTRUCTURE",
    "LOSTANDFOUND", "FOREIGNSECURITYPRINCIPALS", "NTDS QUOTAS",
    "PROGRAM DATA", "MANAGED SERVICE ACCOUNTS",
    "MICROSOFT EXCHANGE SECURITY GROUPS", "KEYS", "WINSOCKSERVICES",
    "RPCSERVICES", "TPMSYSTEMS", "AIA", "ENROLLMENT SERVICES",
    "PUBLIC KEY SERVICES", "SERVICES", "CERTIFICATE TEMPLATES",
    "CERTIFICATION AUTHORITIES", "KRA", "OID", "CONFIGURATION",
    "SCHEMA", "POLICIES", "NTL", "PKI HEALTH",
    "ADMINSDHOLDER",   # default Tier Zero object, identified by its DN
})

# Local accounts that exist on every Windows host: not org-specific, so a
# bare occurrence (LocalNames) is kept.
UNIVERSAL_ACCOUNT_NAMES: frozenset = frozenset({
    "ADMINISTRATOR", "GUEST", "DEFAULTACCOUNT",
})

# SharpHound and RustHound-CE put this sentinel in LocalGroups[].Name for a
# domain controller's BUILTIN alias. It is not a group name — leave it alone.
_LOCAL_GROUP_SENTINELS: frozenset = frozenset({"IGNOREME"})

# Member.ObjectType -> bucket used when the reference is a bare name, and the
# bucket used for the CN= components when it is a distinguished name.
_OBJECT_TYPE_BUCKETS = {
    "Computer":      ("computers", TYPE_COMPUTER),
    "User":          ("users", TYPE_USER),
    "Group":         ("groups", TYPE_GROUP),
    "Gpo":           ("gpos", TYPE_GPO),
    "OU":            ("ous", TYPE_OU),
    "CertTemplate":  ("certtemplates", TYPE_CERTTEMPLATE),
    "EnterpriseCA":  ("cas", TYPE_CA),
    "RootCA":        ("cas", TYPE_CA),
    "AIACA":         ("cas", TYPE_CA),
}

# Buckets a whole word is looked up in when found inside free text.
_NAME_BUCKETS = ("users", "computers", "groups", "gpos", "ous", "cas",
                 "certtemplates", "containers")
_HOST_BUCKETS = ("computers", "users", "cas")


# ---------------------------------------------------------------------------
# Core masking helpers
# ---------------------------------------------------------------------------

def _mask_domain(domain: str, store: MappingStore) -> str:
    """Mask a bare domain name like TRAINING.LOCAL."""
    domain_token, _ = store.register_domain_and_triple(
        domain, _domain_to_fake_triple(domain)
    )
    return domain_token


def _domain_to_fake_triple(domain: str) -> str:
    return f"__domain__{domain.upper()}__"


def _mask_host_or_domain(name: str, store: MappingStore) -> str:
    """
    Mask a dotted name that is either a domain (CORP.LOCAL) or a host inside
    one (WS01.CORP.LOCAL). An object's own domain is registered before any of
    its relationship fields are processed, so an unregistered name whose parent
    IS registered is a hostname — and gets the same token as the computer.
    """
    if store.is_masked(name):
        return name
    if store.get("domains", name):
        return _mask_domain(name, store)

    host, _, parent = name.partition(".")
    if parent and store.get("domains", parent):
        return (f"{store.register('computers', host, TYPE_COMPUTER)}"
                f".{_mask_domain(parent, store)}")
    return _mask_domain(name, store)


def _is_sid_like(value: str) -> bool:
    """
    Return True if a string is a SID or a domain-prefixed SID, e.g.:
        S-1-5-21-1-2-3-512
        S-1-5-32-544
        S-1-1-0
        TRAINING.LOCAL-S-1-5-32-544
    Used to detect names/identifiers that are actually SIDs so they get
    masked consistently with SID handling rather than as free-text names.
    """
    if not value:
        return False
    if value.upper().startswith("S-1-"):
        return True
    if re.search(r'-S-1-[0-9]', value, re.IGNORECASE):
        return True
    return False


def _mask_sid(sid: str, store: MappingStore) -> str:
    """
    Mask a SID string, preserving structure. Idempotent: a SID that already
    carries a fake triple or a masked prefix is returned unchanged.
    """
    # Domain-prefixed SID: DOMAIN.LOCAL-<wellknown SID body>
    # e.g. TRAINING.LOCAL-S-1-1-0, TRAINING.LOCAL-S-1-5-11, TRAINING.LOCAL-S-1-5-32-544
    m = _RE_DOMAIN_PREFIXED_SID.match(sid)
    if m:
        domain_part = m.group(1)
        sid_body    = m.group(2)   # full "S-1-..." preserved verbatim
        masked_domain = _mask_host_or_domain(domain_part, store)
        return f"{masked_domain}-{sid_body}"

    # Standard domain SID: S-1-5-21-A-B-C[-RID...]
    m = _RE_DOMAIN_SID.match(sid)
    if m:
        prefix   = m.group(1)
        triple   = m.group(2)
        trailing = m.group(3)
        if not store.is_fake_triple(triple):
            _, triple_token = store.register_domain_and_triple(
                f"__triple__{triple.upper()}__", triple
            )
            return f"{prefix}{triple_token}{trailing}"

    return sid


def _mask_name_at_domain(name: str, store: MappingStore, name_type: str,
                          type_name: str) -> str:
    """Mask a NAME@DOMAIN string."""
    m = _RE_AT_DOMAIN.match(name)
    if not m:
        return store.register(_type_to_bucket(name_type), name, type_name)
    bare, domain = m.group(1), m.group(2)
    # The part after '@' is normally the domain, but local groups use the
    # host instead: ADMINISTRATORS@WS01.CORP.LOCAL.
    masked_domain = _mask_host_or_domain(domain, store)

    if name_type in ("group", "container") and (
        is_default_group(bare) or bare.upper() in TIER_ZERO_NAMED_ASSETS
    ):
        return f"{bare}@{masked_domain}"

    bucket = _type_to_bucket(name_type)
    if _RE_GUID.match(bare):
        # A GPO without a display name is called by its GUID. GUIDs are not
        # org-specific and are kept everywhere else (DN, gpcpath), so keep
        # the name too instead of minting a token for it.
        masked_bare = bare
    else:
        masked_bare = store.register(bucket, bare, type_name)
    return f"{masked_bare}@{masked_domain}"


def _type_to_bucket(name_type: str) -> str:
    return {
        "user":         "users",
        "computer":     "computers",
        "group":        "groups",
        "gpo":          "gpos",
        "ou":           "ous",
        "domain":       "domains",
        "container":    "containers",
        "ca":           "cas",
        "certtemplate": "certtemplates",
    }.get(name_type, "users")


def _mask_dn(dn: str, store: MappingStore, obj_type: str) -> str:
    """
    Mask a Distinguished Name component by component. All DC labels collapse
    into ONE DC=<domain token>: a token has no dots, so replacing label by
    label could only ever cover the first one and would leave the 2nd, 3rd,
    ... in clear (DC=x-domain1,DC=corp,DC=example,DC=com). BloodHound CE
    builds the hierarchy from object references, not from DN depth, so the
    shorter form re-imports exactly the same. Idempotent — an already-masked
    DN keeps its tokens.
    """
    if not dn:
        return dn
    parts = _RE_DN_COMPONENT.findall(dn)
    if not parts:
        # Not parseable as a DN: mask it whole rather than pass it through.
        return store.register("containers", dn, TYPE_CONTAINER)

    dc_labels = [v for k, v in parts if k.upper() == "DC"]
    masked_dc = None
    if dc_labels:
        masked_dc = (
            next((v for v in dc_labels if store.is_masked(v)), None)
            or _mask_domain(".".join(dc_labels), store)
        )

    result_parts = []
    dc_written = False

    for attr, value in parts:
        attr_up = attr.upper()
        if attr_up == "DC":
            if not dc_written:
                result_parts.append(f"DC={masked_dc}")
                dc_written = True
        elif attr_up == "CN":
            result_parts.append(f"CN={_mask_cn_value(value, obj_type, store)}")
        elif attr_up == "OU":
            if value.upper() in DEFAULT_GROUP_NAMES:
                result_parts.append(f"OU={value}")
            else:
                result_parts.append(f"OU={store.register('ous', value, TYPE_OU)}")
        else:
            # Rare X.500 attributes (O=, L=, ...) carry free text too.
            result_parts.append(
                f"{attr}={store.register('containers', value, TYPE_CONTAINER)}"
            )

    return ",".join(result_parts)


def _mask_cn_value(value: str, obj_type: str, store: MappingStore) -> str:
    """Mask a CN= value based on object type context."""
    if re.match(r'^\{[0-9A-F-]{36}\}$', value, re.IGNORECASE):
        return value
    if value.upper() in SYSTEM_CNS or value.upper() in TIER_ZERO_NAMED_ASSETS:
        return value
    type_map = {
        "users":         ("users",         TYPE_USER),
        "computers":     ("computers",     TYPE_COMPUTER),
        "groups":        ("groups",        TYPE_GROUP),
        "gpos":          ("gpos",          TYPE_GPO),
        "ous":           ("ous",           TYPE_OU),
        "domains":       ("domains",       TYPE_DOMAIN),
        "cas":           ("cas",           TYPE_CA),
        "aiacas":        ("cas",           TYPE_CA),
        "enterprisecas": ("cas",           TYPE_CA),
        "certtemplates": ("certtemplates", TYPE_CERTTEMPLATE),
        "containers":    ("containers",    TYPE_CONTAINER),
    }
    bucket, ttype = type_map.get(obj_type, ("containers", TYPE_CONTAINER))
    return store.register(bucket, value, ttype)


def _mask_fqdn(fqdn: str, store: MappingStore, host_type: str = "computer") -> str:
    """Mask HOSTNAME.DOMAIN.TLD, or a bare HOSTNAME."""
    bucket_map = {
        "computer": ("computers", TYPE_COMPUTER),
        "ca":       ("cas",       TYPE_CA),
    }
    bucket, ttype = bucket_map.get(host_type, ("computers", TYPE_COMPUTER))
    m = _RE_FQDN.match(fqdn)
    if not m:
        return store.register(bucket, fqdn, ttype) if fqdn else fqdn
    host, domain = m.group(1), m.group(2)
    masked_host   = store.register(bucket, host, ttype)
    masked_domain = _mask_domain(domain, store)
    return f"{masked_host}.{masked_domain}"


def _mask_spn(spn: str, store: MappingStore) -> str:
    """
    Mask a Service Principal Name in any format.
    Service label is preserved; host and domain parts are masked.
    """
    _WELLKNOWN = {"kadmin/changepw", "host/localhost"}
    if spn.lower() in _WELLKNOWN:
        return spn

    m = _RE_SPN_BASE.match(spn)
    if not m:
        return spn

    service_label = m.group(1)
    host_part     = m.group(2)

    # Split on "/" for multi-segment SPNs (e.g. ldap/host/domain or HOST/host/NETBIOS)
    sub_segments = host_part.split("/")
    masked_segments = []

    for i, seg in enumerate(sub_segments):
        # Handle :port or :instance suffix
        if ":" in seg:
            host_bit, colon_suffix = seg.split(":", 1)
            masked_host = _mask_spn_token(host_bit, store, i)
            masked_segments.append(f"{masked_host}:{colon_suffix}")
        else:
            masked_segments.append(_mask_spn_token(seg, store, i))

    return f"{service_label}/{'/'.join(masked_segments)}"


def _mask_spn_token(token: str, store: MappingStore, position: int) -> str:
    """Mask a single token within an SPN (host name, realm, NetBIOS domain)."""
    if not token or store.is_masked(token):
        return token
    # 3-part FQDN (host.domain.tld)
    if _RE_FQDN.match(token):
        return _mask_fqdn(token, store, "computer")
    # UUID._subdomain.domain.local pattern
    # e.g. a8373867-56d0-486b-88b5-5848fcb5fcfb._msdcs.training.local
    dot_parts = token.split(".", 1)
    if len(dot_parts) == 2 and re.match(r"^[0-9A-F]{8}-", dot_parts[0], re.IGNORECASE):
        # Strip leading underscore-prefixed service labels (like _msdcs)
        # and mask the real domain part that follows
        remainder = dot_parts[1]
        service_prefix = ""
        if remainder.startswith("_"):
            sub = remainder.split(".", 1)
            if len(sub) == 2:
                service_prefix = sub[0] + "."
                remainder = sub[1]
        masked_domain = _mask_domain(remainder, store) if "." in remainder else remainder
        return f"{dot_parts[0]}.{service_prefix}{masked_domain}"
    # UUID alone (no dots) — preserve, not org-specific
    if re.match(r"^[0-9A-F]{8}-[0-9A-F]{4}-", token, re.IGNORECASE):
        return token
    # 2-part domain name used as realm suffix (e.g. "training.local")
    # Appears in SPNs like: GC/host.domain/training.local
    if len(dot_parts) == 2 and "." not in dot_parts[1]:
        if re.match(r"^[A-Z0-9][A-Z0-9-]*$", dot_parts[0], re.IGNORECASE) and            re.match(r"^[A-Z]{2,}$", dot_parts[1], re.IGNORECASE):
            return _mask_domain(token, store)
    # Plain host / NetBIOS label (no dots)
    if re.match(r"^[A-Z0-9][A-Z0-9_\-]*$", token, re.IGNORECASE):
        if position == 0:
            return store.register("computers", token, TYPE_COMPUTER)
        else:
            # Could be NetBIOS domain label or short hostname
            return store.register("domains", token, TYPE_DOMAIN)
    # Anything else after the service class is still an account or instance
    # name of this org: mask it rather than pass it through.
    if position == 0:
        return store.register("computers", token, TYPE_COMPUTER)
    return store.register("domains", token, TYPE_DOMAIN)


def _mask_gpcpath(path: str, store: MappingStore) -> str:
    r"""Mask domain names in a GPO gpcpath UNC path."""
    if not path:
        return path
    m = _RE_GPCPATH.match(path)
    if m:
        slash   = m.group(1)
        domain1 = m.group(2)
        mid     = m.group(3)
        domain2 = m.group(4)
        tail    = m.group(5) or ""
        return f"{slash}{_mask_domain(domain1, store)}{mid}{_mask_domain(domain2, store)}{tail}"
    return path


def _mask_url(url: str, store: MappingStore) -> str:
    """
    Mask hostname and any org-specific content in a URL.
    The path portion goes through the free-text scrub: embedded FQDNs and
    registered names (e.g. a CA name in /CA01_CES_Kerberos/).
    """
    m = _RE_URL_HOST.match(url)
    if not m:
        return url
    scheme = m.group(1)
    host   = m.group(2)
    rest   = m.group(3)

    if "." in host:
        masked_host = _mask_fqdn(host, store, "ca")
    else:
        masked_host = store.register("computers", host, TYPE_COMPUTER)

    masked_rest = _scrub_text(rest, store)
    return f"{scheme}{masked_host}{masked_rest}"


# ---------------------------------------------------------------------------
# Free-text scrubbing (error strings, URLs)
# ---------------------------------------------------------------------------

def _scrub_fqdns_in_text(text: str, store: MappingStore) -> str:
    """
    Replace any FQDN (host.domain.tld or domain.tld) found in free-text
    with masked tokens. Used for error strings, URL paths, description fields.
    """
    if not text:
        return text

    def replace_fqdn(match: re.Match) -> str:
        candidate = match.group(1)
        fqdn_m = _RE_FQDN.match(candidate)
        if fqdn_m:
            return _mask_fqdn(candidate, store, "computer")
        if "." in candidate:
            return _mask_domain(candidate, store)
        return candidate

    return _RE_EMBEDDED_FQDN.sub(replace_fqdn, text)


def _scrub_hostnames_and_sids(text: str, store: MappingStore) -> str:
    """
    Mask dotted host/domain names and domain SIDs wherever they occur in
    *text*. Applied to every string the safety net sees: both patterns are
    unambiguous, and both steps are idempotent.
    """
    text = _scrub_fqdns_in_text(text, store)
    return _RE_SID_IN_TEXT.sub(lambda m: _mask_sid(m.group(0), store), text)


def _scrub_text(text: str, store: MappingStore) -> str:
    """
    Mask org-specific names inside free text (collector error strings, URLs).
    On top of _scrub_hostnames_and_sids:
      - registered names appearing as whole words: CA names in any casing,
        and names that are ALL-CAPS or hostname-shaped — the two shapes
        collectors write AD names in. Plain English words never match.
    Idempotent: tokens and already-faked triples are left alone.
    """
    if not text:
        return text
    text = _scrub_hostnames_and_sids(text, store)

    # CA names are few and may be mixed-case: match them explicitly.
    for original, token in store.iter_bucket("cas"):
        text = re.sub(
            r'(?<![A-Z0-9])' + re.escape(original) + r'(?![A-Z0-9])',
            token, text, flags=re.IGNORECASE,
        )

    def mask_word(m: re.Match) -> str:
        word = m.group(0)
        # A sentence-final name picks up its full stop: "…unreachable on WS01."
        core = word.rstrip(".-")
        if len(core) < 4 or store.is_masked(core) or _RE_GUID.match(core):
            return word
        all_caps = core.isupper()
        hostname_shaped = (
            any(c.isalpha() for c in core)
            and ("-" in core or any(c.isdigit() for c in core))
        )
        if not (all_caps or hostname_shaped):
            return word
        for bucket in (_NAME_BUCKETS if all_caps else _HOST_BUCKETS):
            token = store.get(bucket, core)
            if token:
                return token + word[len(core):]
        return word

    return _RE_TEXT_WORD.sub(mask_word, text)


# ---------------------------------------------------------------------------
# Object references
# ---------------------------------------------------------------------------

def _mask_account_name(name: str, store: MappingStore,
                       object_type: Optional[str] = None) -> str:
    """
    Mask a bare account / group / host name that appears as a reference
    (LocalNames, an unresolved Member). *object_type* is the collector's
    Member.ObjectType and picks the bucket; anything else is a "container".
    Default AD names and universal local accounts are kept.
    """
    bare = name.rsplit("\\", 1)[-1].rsplit("@", 1)[0].strip().upper()
    if (bare in DEFAULT_GROUP_NAMES or bare in TIER_ZERO_NAMED_ASSETS
            or bare in UNIVERSAL_ACCOUNT_NAMES):
        return name
    bucket, ttype = _OBJECT_TYPE_BUCKETS.get(object_type or "",
                                             ("containers", TYPE_CONTAINER))
    return store.register(bucket, name, ttype)


def _mask_reference(value: str, store: MappingStore,
                    object_type: Optional[str] = None,
                    obj_type: Optional[str] = None) -> str:
    """
    Mask an object reference (an ObjectIdentifier-style value) in any form a
    collector emits: GUID, SID, domain-prefixed SID, distinguished name,
    SPN / host name / FQDN (with an optional :port or :instance suffix), or a
    bare account name. GUIDs and well-known SIDs are returned unchanged.

    *object_type* is the reference's own Member.ObjectType; *obj_type* is the
    enclosing file's meta.type and is only consulted for the object's own
    (top-level) identifier.
    """
    if not isinstance(value, str) or not value or store.is_masked(value):
        return value
    object_type = object_type or None
    if _RE_GUID.match(value):
        return value
    if _RE_DN_SHAPE.match(value):
        if object_type is not None:
            dn_type = _OBJECT_TYPE_BUCKETS.get(
                object_type, ("containers", TYPE_CONTAINER))[0]
        else:
            dn_type = obj_type or "containers"
        return _mask_dn(value, store, dn_type)
    if _is_sid_like(value):
        return _mask_sid(value, store)
    if "/" in value:
        return _mask_spn(value, store)
    core, sep, suffix = value.partition(":")
    if "." in core:
        masked = _mask_host_or_domain(core, store)
    else:
        masked = _mask_account_name(core, store, object_type)
    return f"{masked}{sep}{suffix}"


# ---------------------------------------------------------------------------
# Per-object-type masking dispatch
# ---------------------------------------------------------------------------

def _link_domain_from_props(props: dict, obj: dict, obj_type: str,
                             store: MappingStore) -> None:
    """
    If this object exposes both a domain NAME and the domain SID triple, link
    them authoritatively so they share one token. Sources, in priority order:
      - domain object: Properties.name (FQDN) + ObjectIdentifier/domainsid
      - any object:    Properties.domain (FQDN) + Properties.domainsid
    """
    def triple_of(sid: str):
        if not sid:
            return None
        m = _RE_DOMAIN_SID.match(sid)
        return m.group(2) if m else None

    # Domain object: its own name is the FQDN, OID/domainsid is the SID
    if obj_type == "domains":
        name = props.get("name")
        sid  = obj.get("ObjectIdentifier") or props.get("domainsid")
        triple = triple_of(sid)
        if name and triple and not _is_sid_like(name) and not store.is_masked(name):
            store.link_domain_triple(name, triple)
            return

    # Any object with domain + domainsid
    name = props.get("domain")
    triple = triple_of(props.get("domainsid"))
    if name and triple and not store.is_masked(name):
        store.link_domain_triple(name, triple)


def mask_object(obj: dict, obj_type: str, store: MappingStore) -> dict:
    """
    Return a deep copy of *obj* with all org-specific fields masked.
    *obj_type* is the value of meta.type (e.g. "users", "computers", ...).
    """
    o = copy.deepcopy(obj)
    props = o.get("Properties", {})

    # ---- Link domain name <-> domain SID triple UPFRONT --------------------
    # Whenever an object carries both its domain name and the domain SID, link
    # them so they resolve to ONE domain token. Doing this first prevents the
    # one-sided placeholder entries (__DOMAIN__ / __TRIPLE__) that otherwise
    # leave unresolvable anomalies in mapping.json.
    _link_domain_from_props(props, o, obj_type, store)

    # ---- Common Properties fields ----------------------------------------
    # An empty domain (some RustHound-CE objects) must stay empty: registering
    # "" would mint a domain token for it.
    if props.get("domain"):
        props["domain"] = _mask_domain(props["domain"], store)

    if props.get("domainsid"):
        props["domainsid"] = _mask_sid(props["domainsid"], store)

    if props.get("name"):
        name_val = props["name"]
        # A name can itself be an unresolved SID (e.g. SharpHound couldn't
        # resolve a builtin's friendly name → "DOMAIN.LOCAL-S-1-5-32-544").
        # Mask it the SAME way as a SID so it stays consistent with the OID,
        # rather than turning it into a generic group/user token.
        if _is_sid_like(name_val):
            props["name"] = _mask_sid(name_val, store)
        elif obj_type == "computers" and _RE_FQDN.match(name_val):
            # Computer names are HOSTNAME.DOMAIN.LOCAL (not @DOMAIN format)
            props["name"] = _mask_fqdn(name_val, store, "computer")
        elif obj_type == "domains":
            # Domain object's own name IS the domain FQDN itself
            props["name"] = _mask_domain(name_val, store)
        else:
            props["name"] = _mask_name_at_domain(
                name_val, store,
                _obj_type_to_name_type(obj_type), _obj_type_to_token_type(obj_type)
            )

    if props.get("distinguishedname"):
        props["distinguishedname"] = _mask_dn(
            props["distinguishedname"], store, obj_type
        )

    if props.get("samaccountname"):
        sam = props["samaccountname"]
        dollar_suffix = sam.endswith("$")
        bare = sam.rstrip("$")
        if is_default_group(bare) or bare.upper() in TIER_ZERO_NAMED_ASSETS:
            # Preserved asset (e.g. DnsAdmins): keep samaccountname intact so
            # BloodHound's name/samaccountname-based identification still works,
            # and so we don't register a preserved name into the users bucket.
            masked = bare
        elif obj_type == "computers":
            masked = store.register("computers", bare, TYPE_COMPUTER)
        else:
            masked = store.register("users", bare, TYPE_USER)
        props["samaccountname"] = f"{masked}$" if dollar_suffix else masked

    if props.get("cn"):
        # sitesubnets.cn is the subnet prefix — the same value as name.
        props["cn"] = _mask_cn_value(props["cn"], obj_type, store)

    if props.get("netbios"):
        props["netbios"] = _mask_domain(props["netbios"], store)

    # ---- Free-text / PII / path / secret fields: BLANK unconditionally ------
    # These carry org-specific data (names, paths, phone numbers, passwords,
    # addresses) with no structural value for attack-path analysis, and cannot
    # be reliably pattern-masked. Blanking is the only safe option. See
    # BLANK_FIELDS for the complete list.
    for field in BLANK_FIELDS:
        if field in props and props[field]:
            props[field] = "" if isinstance(props[field], str) else props[field]

    if props.get("email"):
        props["email"] = _mask_email(props["email"], store)

    if props.get("serviceprincipalnames"):
        props["serviceprincipalnames"] = [
            _mask_spn(s, store) for s in props["serviceprincipalnames"]
        ]

    if props.get("sidhistory"):
        props["sidhistory"] = [_mask_sid(s, store) for s in props["sidhistory"]]

    if props.get("allowedtodelegate"):
        # SPN, host name, or host[:instance]
        props["allowedtodelegate"] = [
            _mask_reference(h, store, "Computer")
            for h in props["allowedtodelegate"]
        ]

    # ---- Type-specific Properties ----------------------------------------
    if obj_type == "gpos":
        if props.get("gpcpath"):
            props["gpcpath"] = _mask_gpcpath(props["gpcpath"], store)

    if obj_type in ("enterprisecas", "aiacas"):
        if props.get("caname"):
            props["caname"] = store.register("cas", props["caname"], TYPE_CA)
        if props.get("unresolvedpublishedtemplates"):
            props["unresolvedpublishedtemplates"] = [
                store.register("certtemplates", t, TYPE_CERTTEMPLATE)
                for t in props["unresolvedpublishedtemplates"]
            ]

    if props.get("dnshostname"):
        # enterprisecas / aiacas: the CA's host; siteservers: the server's host
        props["dnshostname"] = _mask_fqdn(
            props["dnshostname"], store,
            "ca" if obj_type in ("enterprisecas", "aiacas") else "computer",
        )

    # DN-valued properties that point at another object
    if props.get("serverreference"):
        props["serverreference"] = _mask_dn(
            props["serverreference"], store, "computers"
        )
    if props.get("siteobject"):
        props["siteobject"] = _mask_dn(props["siteobject"], store, obj_type)

    # ---- Top-level SID / relationship fields -----------------------------
    _mask_toplevel_sids(o, store)
    _mask_aces(o.get("Aces", []), store)
    _mask_members(o.get("Members", []), store)
    _mask_members(o.get("AllowedToDelegate", []), store)
    _mask_members(o.get("AllowedToAct", []), store)
    _mask_members(o.get("HasSIDHistory", []), store)
    _mask_members(o.get("EnabledCertTemplates"), store)
    for member_key in ("GroupLink", "ServerIs"):
        if isinstance(o.get(member_key), dict):
            _mask_members([o[member_key]], store)

    for sid_field in ("PrimaryGroupSID", "DomainSID", "HostingComputer", "ForestRootIdentifier"):
        if o.get(sid_field):
            o[sid_field] = _mask_sid(o[sid_field], store)

    if o.get("ObjectIdentifier"):
        # SIDs and GUIDs (kept) — and, depending on the collector, DNs.
        o["ObjectIdentifier"] = _mask_reference(
            o["ObjectIdentifier"], store, obj_type=obj_type
        )

    _mask_contained_by(o.get("ContainedBy"), store)
    _mask_child_objects(o.get("ChildObjects", []), store)
    _mask_trusts(o.get("Trusts", []), store)
    _mask_gpo_changes(o.get("GPOChanges"), store)
    _mask_local_groups(o.get("LocalGroups", []), store)

    for sess_key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
        _mask_sessions(o.get(sess_key), store)

    _mask_user_rights(o.get("UserRights", []), store)
    _mask_spn_targets(o.get("SPNTargets", []), store)
    _mask_smb_info(o.get("SmbInfo"), store)
    _mask_ca_registry(o.get("CARegistryData"), store)
    _mask_http_endpoints(o.get("HttpEnrollmentEndpoints", []), store)

    # ---- Safety net -------------------------------------------------------
    # Everything the explicit handlers do not know about (other collectors'
    # keys and nesting, free text, DN-valued properties) is caught here.
    _safety_net(o, store, obj_type)

    o["Properties"] = props
    return o


# ---------------------------------------------------------------------------
# Field-level helpers
# ---------------------------------------------------------------------------

def _mask_toplevel_sids(o: dict, store: MappingStore) -> None:
    """DumpSMSAPassword is a list of SIDs (SharpHound) or of Member objects (RustHound-CE)."""
    items = o.get("DumpSMSAPassword")
    if not isinstance(items, list):
        return
    for i, item in enumerate(items):
        if isinstance(item, str):
            items[i] = _mask_sid(item, store)
        elif isinstance(item, dict):
            _mask_members([item], store)


def _mask_aces(aces: Optional[list], store: MappingStore) -> None:
    for ace in aces or []:
        if isinstance(ace, dict) and ace.get("PrincipalSID"):
            ace["PrincipalSID"] = _mask_sid(ace["PrincipalSID"], store)


def _mask_members(members: Optional[list], store: MappingStore) -> None:
    """
    Member lists carry {ObjectIdentifier, ObjectType}. The identifier is
    usually a SID or GUID, but collectors also emit a DN (RustHound-CE group
    members that are contacts), a host name / FQDN, or a bare account name.
    """
    for m in members or []:
        if isinstance(m, dict) and m.get("ObjectIdentifier"):
            m["ObjectIdentifier"] = _mask_reference(
                m["ObjectIdentifier"], store, m.get("ObjectType")
            )


def _mask_contained_by(cb: Optional[dict], store: MappingStore) -> None:
    if isinstance(cb, dict) and cb.get("ObjectIdentifier"):
        cb["ObjectIdentifier"] = _mask_reference(
            cb["ObjectIdentifier"], store, cb.get("ObjectType")
        )


def _mask_child_objects(children: Optional[list], store: MappingStore) -> None:
    # Same {ObjectIdentifier, ObjectType} shape as Member lists, but the
    # identifier may be a domain-prefixed well-known SID instead of a GUID.
    _mask_members(children, store)


def _mask_trusts(trusts: Optional[list], store: MappingStore) -> None:
    for t in trusts or []:
        if not isinstance(t, dict):
            continue
        name = t.get("TargetDomainName")
        sid  = t.get("TargetDomainSid")

        # Link the trusted domain's name and SID triple so they share ONE token.
        # link_domain_triple also cleans up any placeholder entries a one-sided
        # earlier call may have created, preventing unresolvable anomalies.
        if name and sid and not store.is_masked(name):
            m = _RE_DOMAIN_SID.match(sid)
            if m:
                store.link_domain_triple(name, m.group(2))

        if sid:
            t["TargetDomainSid"] = _mask_sid(sid, store)
        if name:
            t["TargetDomainName"] = _mask_domain(name, store)


def _mask_gpo_changes(gpc: Optional[dict], store: MappingStore) -> None:
    """
    LocalAdmins / RemoteDesktopUsers / DcomUsers / PSRemoteUsers hold either
    flat members ({ObjectIdentifier, ObjectType}: RustHound-CE) or per-target
    entries with their own Results list and LocalNames.
    """
    if not isinstance(gpc, dict):
        return
    for key in ("LocalAdmins", "RemoteDesktopUsers", "DcomUsers", "PSRemoteUsers"):
        for entry in gpc.get(key) or []:
            _mask_members([entry], store)
            if isinstance(entry, dict):
                _mask_members(entry.get("Results"), store)
                _mask_local_names(entry, store)
    _mask_members(gpc.get("AffectedComputers"), store)


def _mask_local_groups(lgs: Optional[list], store: MappingStore) -> None:
    for lg in lgs or []:
        if not isinstance(lg, dict):
            continue
        if lg.get("ObjectIdentifier"):
            # Domain controller: <DOMAIN>-S-1-5-32-<rid>
            # Member host:      <computer SID>-<rid>
            lg["ObjectIdentifier"] = _mask_sid(lg["ObjectIdentifier"], store)
        if isinstance(lg.get("Name"), str) and lg["Name"] not in _LOCAL_GROUP_SENTINELS:
            # <GROUP>@<HOST> — the default group name is kept, the host is masked
            lg["Name"] = _mask_name_at_domain(lg["Name"], store, "group", TYPE_GROUP)
        _mask_members(lg.get("Results"), store)
        _mask_local_names(lg, store)


def _mask_local_names(block: dict, store: MappingStore) -> None:
    """LocalNames are the local accounts of a host, as plain strings."""
    names = block.get("LocalNames")
    if not isinstance(names, list):
        return
    for i, name in enumerate(names):
        if isinstance(name, str):
            names[i] = _mask_account_name(name, store, "User")


def _mask_sessions(sess: Optional[dict], store: MappingStore) -> None:
    if not sess:
        return
    for r in sess.get("Results", []):
        if r.get("ComputerSID"):
            r["ComputerSID"] = _mask_sid(r["ComputerSID"], store)
        if r.get("UserSID"):
            r["UserSID"] = _mask_sid(r["UserSID"], store)


def _mask_user_rights(rights: Optional[list], store: MappingStore) -> None:
    for right in rights or []:
        if not isinstance(right, dict):
            continue
        _mask_members(right.get("Results"), store)
        _mask_local_names(right, store)


def _mask_spn_targets(targets: Optional[list], store: MappingStore) -> None:
    """
    SPNTargets contain the target computer's SID — or, when it could not be
    resolved, its FQDN — plus Port/Service.
    """
    for t in targets or []:
        if isinstance(t, dict) and t.get("ComputerSID"):
            t["ComputerSID"] = _mask_reference(t["ComputerSID"], store, "Computer")


def _mask_smb_info(smb: Optional[dict], store: MappingStore) -> None:
    """SmbInfo.Result.DnsComputerName contains an FQDN."""
    if not smb:
        return
    result = smb.get("Result")
    if isinstance(result, dict) and result.get("DnsComputerName"):
        result["DnsComputerName"] = _mask_fqdn(
            result["DnsComputerName"], store, "computer"
        )


def _mask_ca_registry(ca_reg: Optional[dict], store: MappingStore) -> None:
    """
    CARegistryData.CASecurity holds the CA's security descriptor as an ACE
    list under "Data" (RustHound-CE) or "Result" (SharpHound). Its compound
    computer-local SIDs carry the real domain triple.
    EnrollmentAgentRestrictions holds raw restriction strings (RustHound-CE)
    or {AgentSID, Targets} entries (SharpHound).
    """
    if not isinstance(ca_reg, dict):
        return
    ca_sec = ca_reg.get("CASecurity")
    if isinstance(ca_sec, dict):
        _mask_aces(ca_sec.get("Data") or ca_sec.get("Result") or [], store)
    ea_rest = ca_reg.get("EnrollmentAgentRestrictions")
    if isinstance(ea_rest, dict):
        for key in ("Data", "Result", "Restrictions"):
            items = ea_rest.get(key)
            if not isinstance(items, list):
                continue
            for i, entry in enumerate(items):
                if isinstance(entry, str):
                    items[i] = _mask_reference(entry, store, "User")
                elif isinstance(entry, dict):
                    if entry.get("AgentSID"):
                        entry["AgentSID"] = _mask_sid(entry["AgentSID"], store)
                    _mask_members(entry.get("Targets"), store)


def _mask_http_endpoints(endpoints: Optional[list], store: MappingStore) -> None:
    for ep in endpoints or []:
        result = ep.get("Result") or {}
        if isinstance(result, dict) and result.get("Url"):
            result["Url"] = _mask_url(result["Url"], store)


def _mask_email(email: str, store: MappingStore) -> str:
    if not email or "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    return f"{store.register('users', local, TYPE_USER)}@{_mask_domain(domain, store)}"


# ---------------------------------------------------------------------------
# Safety net
# ---------------------------------------------------------------------------
# Keys whose string value is an object reference of some form.
_REFERENCE_KEYS: frozenset = frozenset({
    "ObjectIdentifier", "PrincipalSID", "ComputerSID", "UserSID", "AgentSID",
    "TargetDomainSid", "PrimaryGroupSID", "DomainSID", "HostingComputer",
    "ForestRootIdentifier",
})

# Keys whose string value is free text (collector error messages, URLs).
_FREE_TEXT_KEYS: frozenset = frozenset({
    "FailureReason", "Error", "Message", "Status", "Url", "Reason",
})


def _net_string(key: str, value: str, store: MappingStore, obj_type: str,
                object_type: Optional[str]) -> str:
    """Safety-net treatment of one string, decided by its key or its shape."""
    if not value:
        return value
    if key in _REFERENCE_KEYS:
        return _mask_reference(value, store, object_type, obj_type)
    if key == "LocalName":
        return _mask_account_name(value, store, object_type)
    if _RE_DN_SHAPE.match(value):
        return _mask_dn(value, store, obj_type)
    if key in _FREE_TEXT_KEYS:
        return _scrub_text(value, store)
    if "." in value or "S-1-5-21-" in value:
        return _scrub_hostnames_and_sids(value, store)
    return value


def _safety_net(node: Any, store: MappingStore, obj_type: str = "containers") -> int:
    """
    Defence-in-depth pass over an object that has already been through the
    explicit field handlers. It exists because those handlers are written
    against the SharpHound CE schema, while other collectors nest the same
    data under other keys (RustHound-CE: CASecurity.Data, ServerIs,
    IsWebClientRunning, DN-valued Members, siteservers' serverreference, ...).
    Whatever the nesting, every string is checked:
      - *_REFERENCE_KEYS values   -> _mask_reference
      - DN-shaped values          -> _mask_dn
      - *_FREE_TEXT_KEYS values   -> _scrub_text
      - LocalNames entries        -> _mask_account_name
      - anything with a dotted name or a domain SID -> hostname / SID scrub
    Every step is idempotent, so the pass is also re-run over the written
    output once all files have been processed (see sweep_file).
    Returns the number of strings changed.
    """
    changed = 0
    if isinstance(node, dict):
        object_type = node.get("ObjectType") or None
        for key, value in node.items():
            if isinstance(value, str):
                new = _net_string(key, value, store, obj_type, object_type)
            elif key == "LocalNames" and isinstance(value, list):
                new = [_net_string("LocalName", n, store, obj_type, "User")
                       if isinstance(n, str) else n for n in value]
            elif isinstance(value, (dict, list)):
                changed += _safety_net(value, store, obj_type)
                continue
            else:
                continue
            if new != value:
                node[key] = new
                changed += (1 if isinstance(value, str)
                            else sum(a != b for a, b in zip(new, value)))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            if isinstance(item, (dict, list)):
                changed += _safety_net(item, store, obj_type)
            elif isinstance(item, str):
                new = _net_string("", item, store, obj_type, None)
                if new != item:
                    node[i] = new
                    changed += 1
    return changed


def sweep_file(path: Path, store: MappingStore) -> int:
    """
    Re-run the safety net over an already-masked output file and rewrite it
    if anything changed. Free text in an earlier file can mention a name that
    was only registered while a later file was being processed; once every
    file is done, the mapping is complete and the scrub can catch it.
    Returns the number of strings changed.
    """
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    obj_type = (raw.get("meta") or {}).get("type", "unknown")
    changed = 0
    for obj in raw.get("data", []):
        changed += _safety_net(obj, store, obj_type)
    if changed:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, separators=(",", ":"), ensure_ascii=False)
    return changed


# ---------------------------------------------------------------------------
# Type-name helpers
# ---------------------------------------------------------------------------

def _obj_type_to_name_type(obj_type: str) -> str:
    return {
        "users":         "user",
        "computers":     "computer",
        "groups":        "group",
        "gpos":          "gpo",
        "ous":           "ou",
        "domains":       "domain",
        "containers":    "container",
        "enterprisecas": "ca",
        "aiacas":        "ca",
        "certtemplates": "certtemplate",
    }.get(obj_type, "container")


def _obj_type_to_token_type(obj_type: str) -> str:
    return {
        "users":         TYPE_USER,
        "computers":     TYPE_COMPUTER,
        "groups":        TYPE_GROUP,
        "gpos":          TYPE_GPO,
        "ous":           TYPE_OU,
        "domains":       TYPE_DOMAIN,
        "containers":    TYPE_CONTAINER,
        "enterprisecas": TYPE_CA,
        "aiacas":        TYPE_CA,
        "certtemplates": TYPE_CERTTEMPLATE,
    }.get(obj_type, TYPE_CONTAINER)


if __name__ == "__main__":
    import sys
    print(
        "masker.py is a library module — not the CLI entrypoint.\n"
        "Run the tool with:\n\n"
        "  python3 houndmasker.py --new  file1.json file2.json ...\n"
        "  python3 houndmasker.py --extend file1.json file2.json ...\n\n"
        "All files (houndmasker.py, masker.py, mapping.py, safelist.py,\n"
        "token_gen.py) must be in the same directory.",
        file=sys.stderr
    )
    sys.exit(1)
