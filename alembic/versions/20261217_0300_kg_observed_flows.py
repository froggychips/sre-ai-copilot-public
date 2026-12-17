"""kg_observed_flows + kg_observed_flow_snapshots — фактические связи по conntrack

Revision ID: 20261217_0300
Revises: 20261217_0200
Create Date: 2026-12-17 03:00:00.000000

TICKET-19745. Две новые таблицы, существующие не трогаются:

  * kg_observed_flow_snapshots — принятые снимки сборщика netflow-collector
    (идемпотентность по collected_at и покрытие для «трафика нет 7 дней»);
  * kg_observed_flows — связь workload → workload (+ Service, протокол,
    порт) с first/last_seen_at, seen_count и метками для предполётного чека.

Отдельные таблицы, а не kind в kg_service_edges: потребители рёбер (decay,
контракт kind-ов, MCP kg_service_edges / kg_blast_radius) их не видят и
не меняют поведения. CREATE TABLE не берёт блокировок на существующие
таблицы; lock_timeout — по общему правилу (POSTMORTEM 2026-08-08 §3.2).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261217_0300"
down_revision = "20261217_0200"
branch_labels = None
depends_on = None

_LOCK_TIMEOUT = "5s"


def _set_lock_timeout() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(sa.text(f"SET LOCAL lock_timeout = '{_LOCK_TIMEOUT}'"))


def upgrade() -> None:
    _set_lock_timeout()
    op.create_table(
        "kg_observed_flow_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("collected_at", sa.DateTime(), nullable=False),
        sa.Column("ingested_at", sa.DateTime(), nullable=False),
        sa.Column("nodes_total", sa.Integer(), nullable=False),
        sa.Column("nodes_failed", sa.Integer(), nullable=False),
        sa.Column("flows_total", sa.Integer(), nullable=False),
        sa.Column("flows_kept", sa.Integer(), nullable=False),
        sa.Column("dropped", sa.JSON(), nullable=True),
        sa.UniqueConstraint("collected_at", name="uq_kg_observed_flow_snapshots_collected_at"),
    )
    op.create_table(
        "kg_observed_flows",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("src_namespace", sa.String(), nullable=False),
        sa.Column("src_workload", sa.String(), nullable=False),
        sa.Column("src_kind", sa.String(), nullable=True),
        sa.Column("dst_namespace", sa.String(), nullable=False),
        sa.Column("dst_workload", sa.String(), nullable=False),
        sa.Column("dst_kind", sa.String(), nullable=True),
        sa.Column("dst_service", sa.String(), nullable=False, server_default=""),
        sa.Column("protocol", sa.String(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("seen_count", sa.Integer(), nullable=False),
        sa.Column("conns_last", sa.Integer(), nullable=False),
        sa.Column("src_labels", sa.JSON(), nullable=True),
        sa.Column("dst_labels", sa.JSON(), nullable=True),
        sa.UniqueConstraint(
            "src_namespace", "src_workload", "dst_namespace", "dst_workload",
            "dst_service", "protocol", "port",
            name="uq_kg_observed_flows_key",
        ),
    )
    op.create_index("ix_kg_observed_flows_dst", "kg_observed_flows", ["dst_namespace", "dst_workload"])
    op.create_index("ix_kg_observed_flows_dst_svc", "kg_observed_flows", ["dst_namespace", "dst_service"])
    op.create_index("ix_kg_observed_flows_last_seen", "kg_observed_flows", ["last_seen_at"])


def downgrade() -> None:
    _set_lock_timeout()
    op.drop_index("ix_kg_observed_flows_last_seen", table_name="kg_observed_flows")
    op.drop_index("ix_kg_observed_flows_dst_svc", table_name="kg_observed_flows")
    op.drop_index("ix_kg_observed_flows_dst", table_name="kg_observed_flows")
    op.drop_table("kg_observed_flows")
    op.drop_table("kg_observed_flow_snapshots")
