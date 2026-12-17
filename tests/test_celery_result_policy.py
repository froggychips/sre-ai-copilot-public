"""Результаты Celery-задач хранятся только там, где их читают.

До 17.12.2026 каждая задача писала celery-task-meta-* в Redis на сутки —
32 тыс. ключей, которые никто не открывал.
"""
from app.workers.tasks import celery_app

# Задачи, чей результат/статус читают через AsyncResult или .get().
_RESULT_READERS = {"generate_reply", "process_incident", "netpol_preflight"}


def _tasks():
    import app.celery_worker  # noqa: F401 — регистрирует generate_reply
    import app.workers.executor_tasks as ex

    return celery_app.tasks, ex


def test_results_ignored_by_default():
    assert celery_app.conf.task_ignore_result is True
    assert 0 < celery_app.conf.result_expires <= 24 * 3600


def test_result_readers_keep_results():
    tasks, ex = _tasks()
    names = _RESULT_READERS | {ex.TASK_EXECUTOR_DRY_RUN, ex.TASK_EXECUTOR_APPLY}
    for name in names:
        assert tasks[name].ignore_result is False, name


def test_beat_tasks_ignore_results():
    tasks, _ = _tasks()
    for entry in celery_app.conf.beat_schedule.values():
        task = tasks.get(entry["task"])
        if task is None:
            continue
        assert task.ignore_result is True, entry["task"]


def test_job_owner_window_matches_result_expires():
    """/jobs: запись владельца не переживает результат задачи — иначе
    протухший результат отвечал бы PENDING вместо 404."""
    import app.main as main_module

    assert main_module._JOB_OWNER_TTL_SECONDS == int(celery_app.conf.result_expires)
