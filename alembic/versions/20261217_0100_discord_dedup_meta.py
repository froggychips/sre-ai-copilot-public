"""discord_dedup.meta — состояние жизненного цикла карточки

Revision ID: 20261217_0100
Revises: 20261118_0200
Create Date: 2026-12-17 01:00:00.000000

Карточка Discord (строка discord_dedup) до сих пор умела только «повтор →
правка с ×N в футере». Для правки карточки при resolve и для штормовой
карточки (одна обновляемая карточка на волну алертов семейства, например
Nats*) нужно хранить структурированное состояние: когда карточку пометили
resolved, счётчики по alertname, затронутые цели, первое и последнее
срабатывание шторма. Это одна nullable JSON-колонка.

Почему безопасно на горячем пути:

  * ADD COLUMN без DEFAULT и без NOT NULL в PostgreSQL — правка только
    каталога, таблица не переписывается; ACCESS EXCLUSIVE держится
    миллисекунды;
  * discord_dedup маленькая (строки живут окно дедупа, janitor чистит их
    каждые несколько минут — на 17.12.2026 в таблице одна строка);
  * `lock_timeout` 5 с: если таблицу держит висящая транзакция, миграция
    падает и повторяется, а не встаёт в очередь перед всеми писателями
    (POSTMORTEM 2026-08-08 §3.2).

Код читает колонку через getattr/None — старый код с новой схемой и новый
код до миграции продолжают работать (колонка просто пустая).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261217_0100"
down_revision = "20261118_0200"
branch_labels = None
depends_on = None

_LOCK_TIMEOUT = "5s"


def _set_lock_timeout() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(sa.text(f"SET LOCAL lock_timeout = '{_LOCK_TIMEOUT}'"))


def upgrade() -> None:
    _set_lock_timeout()
    op.add_column("discord_dedup", sa.Column("meta", sa.JSON(), nullable=True))


def downgrade() -> None:
    _set_lock_timeout()
    op.drop_column("discord_dedup", "meta")
