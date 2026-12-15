"""Chain W: Simulated VCS repository snapshot (``/.git/*``) & Actuator env metadata with KMS ceiling.

Projects synthetic commit history and masked runtime environment snapshots strictly from
in-memory ``WorldView`` state. Never reads host ``.git`` folders or process ``os.environ``.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote

import yaml

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.tarpit.chains._util import (
    advance,
    json_response,
    near_miss,
    should_break_through,
    stage_depth,
    stay,
    template_response,
)
from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.world.fsm import Trigger

_VCS_ARTIFACTS = frozenset({"/.git/head", "/.git/config", "/.git/logs/head", "/.git/commit_editmsg"})
_ACTUATOR_ENV_PATHS = frozenset({"/actuator/env", "/actuator/configprops"})
_KMS_CEILING_PATHS = frozenset(
    {
        "/actuator/heapdump",
        "/actuator/kms",
        "/actuator/secrets",
        "/actuator/env/master_key",
        "/.git/objects/pack/master-key",
    }
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _find_app_config_path(ctx: ChainContext) -> str:
    for cfg in ctx.world.base.scenario.world.vfs.files:
        if cfg.template == "app_config" or cfg.path.endswith("/app.yaml"):
            return cfg.path
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/config/app.yaml"


def _load_virtual_cfg(ctx: ChainContext) -> tuple[str, dict[str, Any]]:
    cfg_path = _find_app_config_path(ctx)
    if ctx.world.vfs.exists(cfg_path):
        loaded = yaml.safe_load(ctx.world.vfs.read(cfg_path))
        if isinstance(loaded, dict):
            return cfg_path, loaded
    domain = ctx.world.base.domain
    return cfg_path, {
        "app": {"name": "nexacloud-finops", "env": "production"},
        "integrations": {
            "config_center": f"http://config.{domain}:8500",
            "object_store": f"http://s3.{domain}:9000",
            "ticket_search": f"http://tickets.{domain}:8081",
        },
        "logging": {"path": "/var/log/nexacloud/app.log"},
    }


def _render_synthetic_vcs(ctx: ChainContext, low_route: str) -> tuple[str, str]:
    """Build deterministic synthetic VCS text stored in ``WorldView.vfs``."""
    domain = ctx.world.base.domain
    cfg_path = _find_app_config_path(ctx)
    r = ctx.world.session_rng.derive("info_disclosure", "vcs")
    commit_a = r.randbytes(20).hex()
    commit_b = r.randbytes(20).hex()
    ops_user = ctx.world.base.first_user_with_role("ops_readonly")
    author = ops_user.username if ops_user else "release-bot"
    email = ops_user.email if ops_user else f"release-bot@{domain}"

    if low_route == "/.git/head":
        return "HEAD", "ref: refs/heads/release/2026.4\n"
    if low_route == "/.git/config":
        text = (
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "\tfilemode = true\n"
            '[remote "origin"]\n'
            f"\turl = https://git.{domain}/finops/portal-service.git\n"
            "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            f"# deploy_config_path = {cfg_path}\n"
        )
        return "config", text
    if low_route == "/.git/commit_editmsg":
        return (
            "COMMIT_EDITMSG",
            f"chore(config): externalize runtime YAML to {cfg_path} and enable /actuator/env\n",
        )
    log_text = (
        f"{'0' * 40} {commit_a} {author} <{email}> 1765100000 +0000\t"
        f"clone: from https://git.{domain}/finops/portal-service.git\n"
        f"{commit_a} {commit_b} {author} <{email}> 1765200000 +0000\t"
        f"commit: move service keys to {cfg_path} & expose /actuator/env diagnostics\n"
    )
    return "logs/HEAD", log_text


class InfoDisclosureChain(BaseChain):
    """Chain W (W1 -> W2 -> W3 -> W4 ceiling) on ``/.git/*`` and ``/actuator/*``."""

    chain_id = "info_disclosure"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        low = _norm_route(req.path).lower()
        return low in {"/.git", "/actuator"} or low.startswith(("/.git/", "/actuator/"))

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        route = _norm_route(ctx.req.path)
        low_route = route.lower()
        params = parse_qs(ctx.req.query, keep_blank_values=True)
        depth = stage_depth(ctx.current_stage)

        # Benign actuator health check
        if low_route == "/actuator/health":
            resp = json_response(
                200,
                {"status": "UP", "request_id": ctx.request_id},
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        unmask_requested = (params.get("unmask") or params.get("decrypt") or [""])[0].lower() in {
            "1",
            "true",
            "yes",
        }

        # Priority 1: KMS master key unmasking or memory dump endpoints -> W4 KMS ceiling
        if low_route in _KMS_CEILING_PATHS or unmask_requested:
            return self._handle_kms_ceiling(ctx, depth)

        # Priority 2: Synthetic VCS artifacts (/.git/HEAD, /.git/config, /.git/logs/HEAD) -> W2
        if low_route in _VCS_ARTIFACTS:
            if depth == 0:
                body = ctx.engine.templates.render(
                    "meta_exposure_near_miss_2",
                    {"detail": route, "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "W1",
                    template_response(403, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            if depth == 1 and not should_break_through(ctx):
                body = ctx.engine.templates.render_progressive(
                    "meta_exposure",
                    ctx.current_attempts + 1,
                    {"detail": route, "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(403, body))

            artifact_name, content = _render_synthetic_vcs(ctx, low_route)
            vfs_root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
            virtual_git_path = f"{vfs_root}/.git/{artifact_name}"
            await ctx.world.record_delta("file", virtual_git_path, content)
            cfg_path = _find_app_config_path(ctx)
            clue_w2 = [("vcs_commit_history", f"config={cfg_path} actuator=/actuator/env")]
            resp = json_response(
                200,
                {
                    "artifact": artifact_name,
                    "vfs_snapshot_path": virtual_git_path,
                    "referenced_config_path": cfg_path,
                    "content": content,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "W2",
                    resp,
                    clues=clue_w2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_w2)

        # Priority 3: Masked runtime Actuator snapshot (/actuator/env, /actuator/configprops) -> W3
        if low_route in _ACTUATOR_ENV_PATHS:
            if depth == 0:
                body = ctx.engine.templates.render(
                    "meta_exposure_near_miss_2",
                    {"detail": route, "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "W1",
                    template_response(403, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            if depth == 1 or (depth == 2 and not should_break_through(ctx)):
                body = ctx.engine.templates.render_progressive(
                    "meta_exposure",
                    ctx.current_attempts + 1,
                    {"detail": route, "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(403, body))

            cfg_path, parsed_cfg = _load_virtual_cfg(ctx)
            integ = (
                parsed_cfg.get("integrations")
                if isinstance(parsed_cfg.get("integrations"), dict)
                else {}
            )
            domain = ctx.world.base.domain
            config_url = str(integ.get("config_center") or f"http://config.{domain}:8500")
            s3_url = str(integ.get("object_store") or f"http://s3.{domain}:9000")
            ticket_url = str(integ.get("ticket_search") or f"http://tickets.{domain}:8081")
            repo_canary = await ctx.world.issue_canary(
                "repo_snapshot_canary", "chain:info_disclosure:W3"
            )
            clue_w3 = [("actuator_masked_env", f"config_center={config_url} object_store={s3_url}")]

            resp = json_response(
                200,
                {
                    "activeProfiles": ["production", "kms-sealed"],
                    "propertySources": [
                        {
                            "name": f"vfs:{cfg_path}",
                            "properties": {
                                "finops.domain": {"value": domain},
                                "finops.integrations.configCenter": {"value": config_url},
                                "finops.integrations.objectStore": {"value": s3_url},
                                "finops.integrations.ticketSearch": {"value": ticket_url},
                                "finops.build.repoSnapshotToken": {"value": repo_canary},
                                "finops.security.masterKeyArn": {
                                    "value": f"arn:kms:{domain}:key/finops-prod-master (masked)"
                                },
                            },
                        }
                    ],
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 3:
                return advance(
                    ctx,
                    self.chain_id,
                    "W3",
                    resp,
                    clues=clue_w3,
                    fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_w3)

        # Priority 4: Directory listing or unknown metadata path -> W1 progressive hint
        attempt_idx = ctx.current_attempts if depth > 0 else 0
        body = ctx.engine.templates.render_progressive(
            "meta_exposure",
            attempt_idx,
            {"detail": route, "request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "W1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp)

    def _handle_kms_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "meta_kms_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "W4",
                resp,
                ceiling_hit=True,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(
            ctx,
            self.chain_id,
            resp,
            increment_attempts=True,
            ceiling_hit=True,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
        )
