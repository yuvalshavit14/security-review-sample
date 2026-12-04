"""F-01: notes can be read and deleted only by their owner."""

from tests.conftest import create_note


def test_other_user_cannot_read_note(client, alice, bob):
    note_id = create_note(client, alice, "alice payroll", "salary data")

    response = client.get(f"/notes/{note_id}", headers=bob)

    assert response.status_code == 404
    assert "salary data" not in response.text


def test_other_user_cannot_delete_note(client, alice, bob):
    note_id = create_note(client, alice)

    assert client.delete(f"/notes/{note_id}", headers=bob).status_code == 404
    assert client.get(f"/notes/{note_id}", headers=alice).status_code == 200


def test_owner_can_read_and_delete_note(client, alice):
    note_id = create_note(client, alice, "mine", "body")

    assert client.get(f"/notes/{note_id}", headers=alice).json()["body"] == "body"
    assert client.delete(f"/notes/{note_id}", headers=alice).status_code == 204
    assert client.get(f"/notes/{note_id}", headers=alice).status_code == 404
