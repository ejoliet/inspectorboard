import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("scrub", ROOT / "scripts" / "scrub_fixtures.py")
scrub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scrub)

RAW = {
    "findings": [
        {
            "awsAccountId": "987654321098",
            "findingArn": "arn:aws:inspector2:us-east-1:987654321098:finding/abc",
            "vulnerabilityId": "CVE-2026-1234",
            "resources": [
                {
                    "id": "i-0abc123def4567890",
                    "tags": {"Name": "jenkins-master", "Owner": "emmanuel@example.com"},
                    "details": {
                        "awsEc2Instance": {
                            "imageId": "ami-0fedcba987654321",
                            "platform": "AMAZON_LINUX_2023",
                            "ipV4Addresses": ["10.1.2.3", "54.1.2.3"],
                        }
                    },
                }
            ],
            "packages": [{"name": "openssl-libs", "version": "3.0.8", "release": "1.amzn2023"}],
        }
    ],
    "instances": [
        {
            "InstanceId": "i-0abc123def4567890",
            "PrivateIpAddress": "10.1.2.3",
            "SubnetId": "subnet-0123456789abcdef0",
            "Tags": [{"Key": "Name", "Value": "jenkins-master"}, {"Key": "Env", "Value": "prod"}],
        }
    ],
}


def scrub_dir(tmp_path, payload):
    raw_dir, out_dir = tmp_path / "raw", tmp_path / "out"
    raw_dir.mkdir(parents=True)
    for name, value in payload.items():
        (raw_dir / f"{name}.json").write_text(json.dumps(value))
    assert scrub.main([str(raw_dir), str(out_dir)]) == 0
    return {path.stem: json.loads(path.read_text()) for path in out_dir.glob("*.json")}


def test_scrub_replaces_identifiers_and_keeps_vulnerability_data(tmp_path):
    out = scrub_dir(tmp_path, RAW)
    found = out["findings"][0]
    resource = found["resources"][0]

    assert found["awsAccountId"] == "123456789012"
    assert found["findingArn"].startswith("arn:aws:inspector2:us-east-1:123456789012:")
    assert found["vulnerabilityId"] == "CVE-2026-1234"
    assert found["packages"] == [
        {"name": "openssl-libs", "version": "3.0.8", "release": "1.amzn2023"}
    ]
    assert resource["id"] != "i-0abc123def4567890"
    assert re.fullmatch(r"i-\d{17}", resource["id"])
    assert resource["tags"]["Name"].startswith("host-")
    assert resource["tags"]["Owner"] == "redacted"
    assert resource["details"]["awsEc2Instance"]["platform"] == "AMAZON_LINUX_2023"
    assert resource["details"]["awsEc2Instance"]["ipV4Addresses"] == ["192.0.2.2", "198.51.100.2"]

    instance = out["instances"][0]
    assert instance["InstanceId"] == resource["id"]  # same id maps consistently across files
    assert instance["PrivateIpAddress"] == "192.0.2.2"
    assert re.fullmatch(r"subnet-\d{17}", instance["SubnetId"])
    assert {tag["Key"]: tag["Value"] for tag in instance["Tags"]}["Env"] == "redacted"


def test_no_other_account_id_survives(tmp_path):
    out = scrub_dir(tmp_path, RAW)
    text = json.dumps(out)
    assert re.findall(r"(?<!\d)\d{12}(?!\d)", text) == ["123456789012"] * text.count("123456789012")


def test_scrubbing_is_idempotent(tmp_path):
    once = scrub_dir(tmp_path, RAW)
    twice = scrub_dir(tmp_path / "second", once)
    assert twice == once


def test_digits_inside_a_hash_are_left_alone(tmp_path):
    """A git hash in referenceUrls is not an account id; rewriting it breaks the link."""
    url = "https://git.kernel.org/stable/c/10dc987654321098e495f71c771f8641e1ca1907"
    payload = {"findings": [{"referenceUrls": [url], "awsAccountId": "987654321098"}]}
    out = scrub_dir(tmp_path, payload)

    assert out["findings"][0]["referenceUrls"] == [url]
    assert out["findings"][0]["awsAccountId"] == "123456789012"
