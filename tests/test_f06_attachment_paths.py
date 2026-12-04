"""F-06: attachment names cannot escape the owner's upload directory."""

import pytest


def test_upload_rejects_traversal_filename(client, settings, alice):
    response = client.post(
        "/attachments", files={"file": ("../escaped.txt", b"payload")}, headers=alice
    )

    assert response.status_code == 400
    assert not (settings.data_dir / "escaped.txt").exists()


@pytest.mark.parametrize("path", ["..%2Fnotes.db", "%2E%2E%2Fnotes.db"])
def test_download_cannot_read_outside_upload_dir(client, alice, path):
    response = client.get(f"/attachments/{path}", headers=alice)

    assert response.status_code in (400, 404)
    assert b"SQLite format 3" not in response.content


def test_attachments_are_private_to_owner(client, alice, bob):
    client.post("/attachments", files={"file": ("report.txt", b"alice only")}, headers=alice)

    assert client.get("/attachments/report.txt", headers=bob).status_code == 404


def test_upload_and_download_roundtrip(client, alice):
    upload = client.post("/attachments", files={"file": ("report.txt", b"hello")}, headers=alice)
    assert upload.status_code == 201

    download = client.get("/attachments/report.txt", headers=alice)
    assert download.status_code == 200
    assert download.content == b"hello"
