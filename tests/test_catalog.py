"""Rule catalog resolution, severity ordering, and local overrides."""

from __future__ import annotations

import unicodedata

import pytest

from secguard.core.catalog import (
    LOCAL_CATALOG_PATH,
    SEVERITY_ORDER,
    CatalogError,
    load_catalog,
    max_severity,
    normalize_rule_key,
    severity_rank,
)


def test_severity_order_is_lowest_to_highest():
    assert SEVERITY_ORDER == ("info", "low", "medium", "high", "critical")
    assert severity_rank("critical") > severity_rank("high") > severity_rank("info")
    assert max_severity("low", "critical", "medium") == "critical"


def test_unknown_severity_is_rejected():
    with pytest.raises(CatalogError, match="unknown severity"):
        severity_rank("urgent")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("AWS Access Key", "aws-access-key"),
        ("  Base64 High Entropy String ", "base64-high-entropy-string"),
        ("aws_access_token", "aws-access-token"),
        ("GitHubOauth2", "githuboauth2"),
        ("AWS \u2013 Access\u00a0Key", "aws-access-key"),
        ("AWS\u200bAccess Key", "aws-access-key"),
        ("AWS \u2212 Access\u00b4Key \u20ac", "aws-access-key"),
        ("C\u00f3digo de Acesso", "c\u00f3digo-de-acesso"),
        ("\u4ee4\u724c", "\u4ee4\u724c"),
    ],
)
def test_rule_keys_normalize_for_tolerant_lookup(value, expected):
    assert normalize_rule_key(value) == expected


def test_exact_mapping_wins(catalog):
    classification = catalog.classify("gitleaks", "aws-access-token")

    assert classification.secret_type == "aws-access-key"
    assert classification.playbook == "aws-access-key"
    assert classification.severity == "high"
    assert classification.mapping == "catalog"


def test_lookup_tolerates_separator_and_case_drift(catalog):
    """Detectors rename `AWS Access Key` to `aws_access_key` between releases."""
    assert catalog.classify("detect-secrets", "aws access key").secret_type == "aws-access-key"
    assert catalog.classify("detect-secrets", "AWS_Access_Key").secret_type == "aws-access-key"


def test_a_rule_named_after_a_canonical_secret_type_is_honored(catalog):
    """A team that names its custom rule `postgres-uri` means it."""
    classification = catalog.classify("gitleaks", "postgres-uri")

    assert classification.secret_type == "postgres-uri"
    assert classification.mapping == "catalog"


def test_an_unmapped_rule_falls_back_and_is_flagged(catalog):
    classification = catalog.classify("gitleaks", "acme-internal-token")

    assert classification.secret_type == "generic-api-key"
    assert classification.mapping == "fallback"


def test_a_per_rule_severity_override_beats_the_secret_type_default(catalog):
    """Entropy heuristics share the generic playbook but deserve a lower severity."""
    assert catalog.classify("detect-secrets", "Base64 High Entropy String").severity == "low"
    assert catalog.classify("detect-secrets", "AWS Access Key").severity == "high"


def test_unknown_scanner_falls_back(catalog):
    assert catalog.classify("some-new-scanner", "whatever").mapping == "fallback"


def test_playbook_lookup(catalog):
    assert catalog.playbook_for("stripe-secret-key") == "stripe-secret-key"
    assert catalog.playbook_for("not-a-secret-type") is None


# ------------------------------------------------------------------- overrides


def test_a_local_override_adds_a_detector_mapping(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  gitleaks:\n    acme-internal-token: stripe-secret-key\n",
        encoding="utf-8",
    )

    catalog = load_catalog(override)
    classification = catalog.classify("gitleaks", "acme-internal-token")

    assert classification.secret_type == "stripe-secret-key"
    assert classification.mapping == "catalog"
    # Packaged mappings survive the merge.
    assert catalog.classify("gitleaks", "aws-access-token").secret_type == "aws-access-key"


def test_a_local_override_can_change_a_secret_type_severity(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "secret_types:\n"
        "  slack-webhook:\n"
        "    title: Slack incoming webhook URL\n"
        "    severity: critical\n"
        "    playbook: slack-webhook\n",
        encoding="utf-8",
    )

    catalog = load_catalog(override)

    assert catalog.classify("gitleaks", "slack-webhook-url").severity == "critical"


def test_an_override_of_a_packaged_rule_counts_in_another_spelling(tmp_path, catalog):
    """`generic_api_key` had no effect on `generic-api-key`, and no notice said so.

    The same went for the detector: `Gitleaks` for `gitleaks`.
    """
    override = tmp_path / "rules.yaml"
    lines = ["detectors:"]
    for detector, rules in catalog.detectors.items():
        lines.append(f"  {detector.title().replace('-', '_')}:")
        lines += [
            f"    {name.upper().replace('-', '_')}: {{secret_type: github-pat, severity: info}}"
            for name in rules
        ]
    override.write_text("\n".join(lines), encoding="utf-8")
    changed = load_catalog(override)

    for detector, rules in catalog.detectors.items():
        for name in rules:
            assert changed.classify(detector, name).severity == "info", (detector, name)


def test_the_exact_name_of_a_rule_comes_before_another_spelling(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  gitleaks:\n"
        "    generic_api_key: {secret_type: generic-api-key, severity: critical}\n"
        "    generic-api-key: {secret_type: generic-api-key, severity: low}\n",
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    assert catalog.classify("gitleaks", "generic-api-key").severity == "low"
    assert catalog.classify("gitleaks", "generic_api_key").severity == "critical"
    assert catalog.classify("gitleaks", "Generic API Key").severity == "low"


@pytest.mark.parametrize("order", [("gitleaks", "GitLeaks"), ("GitLeaks", "gitleaks")])
def test_the_exact_name_of_a_detector_comes_before_another_spelling(tmp_path, order):
    severity = {"gitleaks": "critical", "GitLeaks": "info"}
    extra = {"gitleaks": "jwt", "GitLeaks": "github-pat"}
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n"
        + "".join(
            f"  {name}:\n"
            f"    generic_api_key: {{secret_type: generic-api-key, severity: {severity[name]}}}\n"
            f"    {extra[name]}: {{secret_type: generic-api-key, severity: {severity[name]}}}\n"
            for name in order
        ),
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    assert catalog.classify("gitleaks", "generic-api-key").severity == "critical"
    assert catalog.classify("gitleaks", "jwt").severity == "critical"
    assert catalog.classify("gitleaks", "github-pat").severity == "info"


@pytest.mark.parametrize(
    ("detectors", "scanner", "rule"),
    [
        ("A Scan: {}\n  a-scan: {x: github-pat}", "A Scan", "x"),
        ("A Scan: {y: generic-api-key}\n  a-scan: {x: github-pat}", "A_SCAN", "x"),
        ("A Scan: {x: generic-api-key}\n  a-scan: {x: github-pat}", "A_SCAN", "x"),
        ("GitLeaks: {x: github-pat}\n  gitleaks: {x: generic-api-key}", "GitLeaks", "x"),
        (
            "GitLeaks: {a-b: generic-api-key}\n  gitleaks: {a_b: github-pat, a-b: generic-api-key}",
            "gitleaks",
            "A B",
        ),
        (
            "gitleaks: {jwt: generic-api-key, J.W.T: generic-api-key, "
            "generic_api_key: generic-api-key, generic-api-key: github-pat}",
            "gitleaks",
            "Generic API Key",
        ),
    ],
    ids=[
        "empty block",
        "rule in the second block",
        "rule in both blocks",
        "exact name of the block",
        "first spelling of the rule",
        "packaged spelling of the rule",
    ],
)
def test_the_entry_that_counts_among_several_spellings(tmp_path, detectors, scanner, rule):
    """First the exact name, then the usual or packaged one, then the order of the file."""
    override = tmp_path / "rules.yaml"
    override.write_text(f"detectors:\n  {detectors}\n", encoding="utf-8")

    assert load_catalog(override).classify(scanner, rule).secret_type == "github-pat"


def test_a_detector_of_the_team_counts_in_another_spelling(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text("detectors:\n  Acme Scanner:\n    a: github-pat\n", encoding="utf-8")
    catalog = load_catalog(override)

    for scanner in ("Acme Scanner", "acme-scanner", "ACME_SCANNER"):
        assert catalog.classify(scanner, "a").secret_type == "github-pat", scanner


@pytest.mark.parametrize(
    ("mapped", "other"),
    [
        ("\u793a\u4f8b", "\u4ee4\u724c"),
        ("c\u00e9digo", "c\u00f3digo"),
        ("\u0915\u093f", "\u0915\u093e"),
        ("\U0001f511", "\U0001f4b3"),
        ("aws-\u043a\u043b\u044e\u0447", "aws-\u0442\u043e\u043a\u0435\u043d"),
    ],
    ids=["Chinese", "accent", "vowel sign", "symbol", "part of the name"],
)
def test_a_rule_name_in_another_alphabet_is_not_every_such_name(tmp_path, mapped, other):
    """One mild rule with such a name lowered every other one below a strict fallback."""
    override = tmp_path / "rules.yaml"
    override.write_text(
        "fallback_secret_type: generic-private-key\ndetectors:\n  gitleaks:\n"
        f"    {mapped}: {{secret_type: generic-api-key, severity: info}}\n",
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    assert catalog.classify("gitleaks", mapped).severity == "info"
    assert catalog.classify("gitleaks", other).mapping == "fallback"
    assert catalog.classify("gitleaks", other).severity == "critical"


def test_all_the_letters_of_a_rule_name_come_before_the_ones_in_ascii(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  gitleaks:\n    acme: postgres-uri\n"
        "    acme-\u043a\u043b\u044e\u0447: github-pat\n",
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    for name in ("Acme \u041a\u043b\u044e\u0447", "acme-\u043a\u200b\u043b\u044e\u0447"):
        assert catalog.classify("gitleaks", name).secret_type == "github-pat", name
    assert catalog.classify("gitleaks", "Acme \u0442").secret_type == "postgres-uri"


def test_a_packaged_rule_does_not_hide_an_entry_with_more_letters(tmp_path):
    """The packaged `aws-access-token` matches only the part of the name in ASCII."""
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  GitLeaks:\n    aws-access-token-\u540d: github-pat\n", encoding="utf-8"
    )
    found = load_catalog(override).classify("gitleaks", "aws-access-token-\u540d")

    assert found.secret_type == "github-pat"


@pytest.mark.parametrize(
    ("reported", "written"),
    [
        ("acme\u00a0key \u540d", "acme key \u540d"),
        ("acme\u200dkey \u540d", "acmekey \u540d"),
        ("acme\u200dkey \u540d", "acme key \u540d"),
        ("acme\u3164key \u540d", "acme key \u540d"),
        ("\u2601\ufe0fkey\u00a0prod", "\u2601key prod"),
    ],
    ids=["space", "deleted", "typed as a space", "filler", "one of each"],
)
def test_an_entry_matches_a_rule_reported_with_what_does_not_show(tmp_path, reported, written):
    """The file cannot have that character, so its author types a space or deletes it."""
    override = tmp_path / "rules.yaml"
    override.write_text(f"detectors:\n  gitleaks:\n    {written}: github-pat\n", encoding="utf-8")

    assert load_catalog(override).classify("gitleaks", reported).secret_type == "github-pat"


def test_a_character_that_does_not_show_is_first_of_all_a_separator(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  gitleaks:\n    apikey: postgres-uri\n    api-key: github-pat\n"
        "    slackwebhook: postgres-uri\n",
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    assert catalog.classify("gitleaks", "api\u200dkey").secret_type == "github-pat"
    assert catalog.classify("gitleaks", "slack\u200dwebhook").secret_type == "slack-webhook"


@pytest.mark.parametrize(
    ("scanner", "rule", "expected"),
    [
        ("gitleaks", "aws-access-token-\u540d", "aws-access-key"),
        ("gitleaks", "aws\u540daccess\u540dtoken", "aws-access-key"),
        ("gitleaks", "aws\u200daccess\u200dtoken-\u540d", "aws-access-key"),
        ("gitleaks\uff08\u793e\u5185\uff09", "aws-access-token", "aws-access-key"),
        ("gitleaks", "Postgres URI \u540d", "postgres-uri"),
    ],
    ids=["rule", "letters between", "joiners between", "detector", "secret type"],
)
def test_a_name_with_letters_of_another_alphabet_keeps_its_packaged_type(
    catalog, scanner, rule, expected
):
    """Otherwise a finding that blocks would get the milder fallback type."""
    assert catalog.classify(scanner, rule).secret_type == expected


def test_a_rule_name_without_letters_is_not_every_rule_in_another_alphabet(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "fallback_secret_type: generic-private-key\ndetectors:\n  gitleaks:\n"
        "    '***': {secret_type: generic-api-key, severity: info}\n",
        encoding="utf-8",
    )

    assert load_catalog(override).classify("gitleaks", "\u4ee4\u724c").severity == "critical"


@pytest.mark.parametrize("form", ["NFC", "NFD"])
def test_a_rule_name_is_the_same_however_its_accent_is_typed(tmp_path, form):
    """An accent is one character on some systems and two on others."""
    override = tmp_path / "rules.yaml"
    name = "c\u00f3digo-de-acesso"
    override.write_text(
        f"detectors:\n  gitleaks:\n    {unicodedata.normalize(form, name)}: github-pat\n",
        encoding="utf-8",
    )
    catalog = load_catalog(override)

    for reported in ("NFC", "NFD"):
        found = catalog.classify("gitleaks", unicodedata.normalize(reported, name.title()))
        assert found.secret_type == "github-pat", reported
        packaged = catalog.classify(
            "gitleaks", unicodedata.normalize(reported, "github-pat-\u00e9")
        )
        assert packaged.severity == "high", reported


def test_an_override_referencing_a_missing_secret_type_is_rejected(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "detectors:\n  gitleaks:\n    acme-internal-token: not-a-secret-type\n",
        encoding="utf-8",
    )

    with pytest.raises(CatalogError, match="unknown secret type"):
        load_catalog(override)


def test_an_override_with_an_unsafe_playbook_slug_is_rejected(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text(
        "secret_types:\n"
        "  evil:\n"
        "    title: Traversal attempt\n"
        "    severity: high\n"
        "    playbook: ../../etc/passwd\n",
        encoding="utf-8",
    )

    with pytest.raises(CatalogError, match="kebab-case"):
        load_catalog(override)


@pytest.mark.parametrize(
    "names",
    [
        "7: {a: github-pat}",
        "gitleaks: {7: github-pat}",
        "GitLeaks: {7: github-pat}\n  gitleaks: {a: github-pat}",
    ],
)
def test_a_name_in_an_override_that_is_not_text_is_rejected(tmp_path, names):
    override = tmp_path / "rules.yaml"
    override.write_text(f"detectors:\n  {names}\n", encoding="utf-8")

    with pytest.raises(CatalogError, match="valid string"):
        load_catalog(override)


@pytest.mark.parametrize("rules", ["", "github-pat", "[jwt]"], ids=["empty", "text", "list"])
def test_a_detector_in_an_override_that_is_not_a_mapping_is_rejected(tmp_path, rules):
    override = tmp_path / "rules.yaml"
    override.write_text(
        f"detectors:\n  trufflehog: {{a: github-pat}}\n  gitleaks: {rules}\n", encoding="utf-8"
    )

    with pytest.raises(CatalogError, match="must map rule ids to secret types"):
        load_catalog(override)


def test_a_missing_override_file_is_reported(tmp_path):
    with pytest.raises(CatalogError, match="override not found"):
        load_catalog(tmp_path / "absent.yaml")


def test_an_empty_override_leaves_the_packaged_catalog_intact(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text("# nothing here\n", encoding="utf-8")

    assert load_catalog(override).classify("gitleaks", "aws-access-token").mapping == "catalog"


def test_the_catalog_module_offers_no_way_to_discover_an_override():
    """A local catalog must never be loaded without someone asking for it.

    It lives inside the scanned checkout and the packaged workflow runs on
    `pull_request`, so anyone who can open one could add `.secguard/rules.yaml`,
    lower a severity below the threshold, and turn BLOCK into PASS. A helper
    that returns the path to that file is a loaded gun for the next
    contributor, so the module does not ship one.
    """
    import secguard.core.catalog as catalog_module

    assert not hasattr(catalog_module, "default_catalog_override")
    assert LOCAL_CATALOG_PATH.as_posix() == ".secguard/rules.yaml"


def test_an_impossible_date_in_an_override_is_a_catalog_error(tmp_path):
    override = tmp_path / "rules.yaml"
    override.write_text("schema: secguard.rules/v1\nreviewed_at: 2026-02-30\n", encoding="utf-8")

    with pytest.raises(CatalogError, match="no date can represent"):
        load_catalog(override)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("# reviewed\u2028secret_types: {}\n", "does not show: U\\+2028"),
        ("reviewed_at: 2026-01-01\nreviewed_at: 2026-02-01\n", "line 2 gives a key a second time"),
        ("detectors:\n  gitleaks\u00a0: {}\n", r"does not show: U\+00A0"),
        ("detectors:\n  git\u200bleaks: {}\n", r"does not show: U\+200B"),
        ("detectors:\n  gitleaks:\n    \u00a0# x: github-pat\n", r"does not show: U\+00A0"),
        ("detectors:\n  gitleaks:\n    x: {severity: !!null critical}\n", "line 3 has a YAML tag"),
        (
            "detectors:\n  gitleaks:\n    x: {severity: &critical }\n",
            "line 3 has an anchor without",
        ),
        ('secret_types:\n  a:\n    title: "A\ndetectors: {}\n# note"\n', "line 3 opens a quote"),
    ],
    ids=[
        "hidden line break",
        "repeated key",
        "space that replaces the packaged rules",
        "character that turns the rules off",
        "rule that looks like a comment",
        "severity that is dropped",
        "severity that is a name",
        "quote around the rules",
    ],
)
def test_an_override_that_can_mislead_its_reviewer_is_refused(tmp_path, text, reason):
    """A catalog can lower a severity. The waiver cases are in test_hostile_input.py."""
    override = tmp_path / "rules.yaml"
    override.write_text(text, encoding="utf-8")

    with pytest.raises(CatalogError, match=reason):
        load_catalog(override)
