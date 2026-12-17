"""kg_netpol_state + kg_netpol_changes: изменения сетевых политик в графе

Revision ID: 20261217_0200
Revises: 20261217_0100
Create Date: 2026-12-17 02:00:00.000000

По TICKET-19727 межнеймспейсный трафик непрода сначала наблюдается
GlobalNetworkPolicy в режиме Log, потом Log заменяется на Deny по классам.
Отказ из-за политики без подсказки выглядит как падение сервиса. Две новые
таблицы: последнее известное состояние политики (база для диффа) и события
«создана / изменена / удалена» для ленты инцидента и правила RCA. Пишет
k8s_netpol_sync (beat, очередь sync, флаг KG_NETPOL_SYNC_ENABLED, по
умолчанию выключен).

Новые пустые таблицы — без блокировок и без backfill. Порядок выката не
важен: без таблиц источник kg_netpol_changes в сборщике контекста падает в
свой savepoint и помечается failed, остальные источники на месте (и он
вообще не опрашивается, пока NETPOL_HYPOTHESIS_ENABLED выключен). Downgrade
безопасен — существующие таблицы не затрагиваются.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261217_0200"
down_revision = "20261217_0100"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kg_netpol_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("namespace", sa.String(), nullable=False, server_default=""),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("spec_hash", sa.String(), nullable=False),
        sa.Column("resource_version", sa.String(), nullable=True),
        sa.Column("generation", sa.BigInteger(), nullable=True),
        sa.Column("summary", sa.JSON(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("kind", "namespace", "name", name="uq_kg_netpol_state_key"),
    )
    op.create_table(
        "kg_netpol_changes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("namespace", sa.String(), nullable=False, server_default=""),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("change", sa.String(), nullable=False),
        sa.Column("effect", sa.String(), nullable=False),
        sa.Column("resource_version", sa.String(), nullable=True),
        sa.Column("generation", sa.BigInteger(), nullable=True),
        sa.Column("order", sa.Float(), nullable=True),
        sa.Column("actions", sa.JSON(), nullable=True),
        sa.Column("baseline", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("new_namespace", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("summary", sa.JSON(), nullable=True),
    )
    op.create_index("ix_kg_netpol_changes_ts", "kg_netpol_changes", ["ts"])


def downgrade() -> None:
    # DROP TABLE берёт ACCESS EXCLUSIVE: без lock_timeout откат, ждущий
    # транзакцию RCA, выстроил бы за собой очередь всех читателей таблиц.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_index("ix_kg_netpol_changes_ts", table_name="kg_netpol_changes")
    op.drop_table("kg_netpol_changes")
    op.drop_table("kg_netpol_state")
