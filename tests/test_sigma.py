from pathlib import Path

from sigma.collection import SigmaCollection

from sentinellog.detection import detect, load_rules
from sentinellog.parsers import parse_lines

ROOT = Path(__file__).resolve().parents[1]


def test_sigma_rules_match_detection_mappings():
    collection = SigmaCollection.load_ruleset([ROOT / "sigma"])
    assert not collection.errors
    ids = [rule.id for rule in collection]
    assert None not in ids
    assert len(set(ids)) == len(ids)

    rules = {
        rule.name.removeprefix("sentinellog_"): {
            str(tag) for tag in rule.tags if str(tag).startswith("attack.t")
        }
        for rule in collection.get_output_rules()
    }
    with (ROOT / "samples/auth.log").open(encoding="utf-8") as source:
        events, _ = parse_lines(source)
    assert rules == {
        finding.rule: {f"attack.{finding.technique.id.lower()}"}
        for finding in detect(events, load_rules())
    }
