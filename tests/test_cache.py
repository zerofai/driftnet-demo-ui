import uuid

import pytest

import api.cache as cache


@pytest.fixture(autouse=True)
def tmp_db_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "_DB_DIR", tmp_path)
    yield tmp_path


def test_write_and_read_list():
    sid = str(uuid.uuid4())
    data = [{"subdomain": "api.example.com"}]
    cache.write(sid, "ct", data)
    result = cache.read(sid, "ct")
    assert result == data


def test_write_and_read_dict():
    sid = str(uuid.uuid4())
    data = {"remaining": 500, "total": 1000}
    cache.write(sid, "quota", data)
    result = cache.read(sid, "quota")
    assert result == data


def test_read_missing_session():
    result = cache.read(str(uuid.uuid4()), "ct")
    assert result is None


def test_read_missing_step():
    sid = str(uuid.uuid4())
    cache.write(sid, "ct", [])
    result = cache.read(sid, "fdns")
    assert result is None


def test_overwrite():
    sid = str(uuid.uuid4())
    cache.write(sid, "ct", [{"subdomain": "a.example.com"}])
    cache.write(sid, "ct", [{"subdomain": "b.example.com"}])
    result = cache.read(sid, "ct")
    assert result == [{"subdomain": "b.example.com"}]


def test_delete_session(tmp_path):
    sid = str(uuid.uuid4())
    cache.write(sid, "ct", [])
    db = tmp_path / f"{sid}.db"
    assert db.exists()
    cache.delete_session(sid)
    assert not db.exists()


def test_delete_nonexistent_session():
    cache.delete_session(str(uuid.uuid4()))  # should not raise


def test_purge_expired(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    sid = str(uuid.uuid4())
    cache.write(sid, "ct", [])

    # backdate the written_at to exceed TTL
    import sqlite3

    db_path = tmp_path / f"{sid}.db"
    old_time = (datetime.now(timezone.utc) - timedelta(minutes=120)).isoformat()
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE results SET written_at = ?", (old_time,))
    conn.commit()
    conn.close()

    monkeypatch.setattr(cache, "_TTL", 60)
    count = cache.purge_expired()
    assert count == 1
    assert not db_path.exists()
