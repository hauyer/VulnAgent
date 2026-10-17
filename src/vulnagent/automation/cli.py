"""Compatibility CLI over the same application graph used by the HTTP API.

No second task lifecycle, verifier or report generator lives here. The CLI
creates one formal Task, runs the shared Orchestrator, and exports the records
already persisted in the ContextRepository. Verification outcomes are only
read back from the formal ``VerificationResult`` objects produced by
VerificationAgent -- this module never synthesizes a verification stage status
of its own.

Research mode defaults to target preparation only (admission ingest plus
harness/build materials; no container, no model, no dynamic run). Dynamic
execution requires explicit ``--execute`` together with the local-authorization
metadata and the round budgets, exactly as the API enforces it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path

from vulnagent.bootstrap import ApplicationServices, build_research_application
from vulnagent.contracts import AgentMessageType, Target, TargetType, TaskStatus
from vulnagent.settings import get_settings
from vulnagent.utils.ids import new_target_id


def build_parser() -> argparse.ArgumentParser:
    """Preserve the automation command while selecting the unified service."""
    parser = argparse.ArgumentParser(prog='python -m vulnagent.automation')
    parser.add_argument('--target', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--ollama-url', default=None)
    parser.add_argument('--model', default='')
    parser.add_argument('--generate-harness', action='store_true')
    parser.add_argument('--rounds', default='60,60,90,120')
    parser.add_argument('--image', default='research-base:m1')
    parser.add_argument('--fixed-source', default=None)
    parser.add_argument('--variant-patch', default=None,
                        help='Optional path to a fix-patch diff; runs variant analysis entry.')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('-v', '--verbose', action='store_true')
    return parser


async def _run(args: argparse.Namespace, services: ApplicationServices | None) -> int:
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    try:
        rounds = [int(n.strip()) for n in args.rounds.split(',')]
    except ValueError as exc:
        raise ValueError('--rounds must be comma-separated integer seconds') from exc
    if not 1 <= len(rounds) <= 8 or any(not 1 <= n <= 3600 for n in rounds):
        raise ValueError('--rounds requires 1 to 8 budgets in 1..3600')
    if services is None:
        settings = get_settings().model_copy(update={
            'vulnagent_profile': 'research', 'storage_backend': 'memory',
            'research_workspace_root': str(out / 'runs'),
            **({'llm_provider': 'ollama', 'reasoner_model': args.model} if args.model else {}),
            **({'ollama_base_url': args.ollama_url} if args.ollama_url else {}),
        })
        services = build_research_application(settings=settings)
    task = services.task_manager.create_task(Target(
        target_id=new_target_id(), path=args.target, target_type=TargetType.PROJECT,
        metadata={'analysis_mode': 'research', 'execute': args.execute,
                  'local_authorized': args.execute, 'fuzz_authorized': args.execute,
                  'dynamic_validation': args.execute,
                  'generate_harness': args.generate_harness or bool(args.model),
                  'rounds': rounds, 'time_budget_seconds': sum(rounds),
                  'image': args.image,
                  **({'fixed_source_path': args.fixed_source} if args.fixed_source else {}),
                  **({'variant_patch_path': args.variant_patch} if args.variant_patch else {})},
    ))
    context = await services.orchestrator.run(task.task_id)
    # Export exactly the stored context used by the API, not a parallel ledger.
    stored = services.context_repository.get_context(task.task_id)
    if stored is not None:
        context = stored
    fuzz_messages = [m for m in context.messages if m.message_type is AgentMessageType.FUZZ_RESULT]
    discovery = fuzz_messages[-1].payload.get('metadata', {}) if fuzz_messages else {}
    stages = dict(discovery.get('stages') or {})
    report = context.reports[-1].model_dump(mode='json') if context.reports else None
    # Formal verification projection only: whatever VerificationAgent actually
    # recorded. The CLI must not invent 'deferred'/'not_required' verbs.
    verification = [v.model_dump(mode='json') for v in context.verifications]
    verdict = {'task_id': task.task_id, 'target_id': task.target.target_id,
               'run_id': discovery.get('run_id'), 'target': args.target,
               'task_status': context.task.status.value,
               'artifact_directory': discovery.get('artifact_directory'),
               'stages': stages,
               'verification': {
                   'count': len(verification),
                   'by_vulnerability_id': {item['vulnerability_id']: item['status']
                                           for item in verification},
                   'results': verification,
               },
               'report': report}
    exports = {'task.json': context.task.model_dump(mode='json'),
               'context.json': context.model_dump(mode='json'),
               'evidence.json': [e.model_dump(mode='json') for e in context.evidence],
               'report.json': report, 'verdict.json': verdict}
    for name, data in exports.items():
        (out / name).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    (out / 'conclusion.md').write_text(_conclusion_markdown(task.task_id, context, stages, report),
                                       encoding='utf-8')
    return 3 if context.task.status is TaskStatus.FAILED else 0


def _conclusion_markdown(task_id: str, context, stages: dict, report: dict | None) -> str:
    """Project the formal stored report; never a second computation of status."""
    content = (report or {}).get('content') or {}
    summary = content.get('summary') or {}
    counts = (content.get('risk_summary') or {}).get('counts') or {}
    ingest = stages.get('ingest', {}).get('status', 'not_run')
    harness = stages.get('harness', {}).get('status', 'not_run')
    episodes = stages.get('episodes', {})
    lines = [
        '# VulnAgent task result',
        '',
        f'- task: {task_id}',
        f'- lifecycle: {context.task.status.value}',
        f'- discovery: ingest={ingest}, harness={harness}, '
        f'episodes={episodes.get("status", "not_run")}',
        f'- findings: {summary.get("finding_count", 0)} '
        f'(confirmed={counts.get("confirmed", 0)}, '
        f'rejected={counts.get("rejected", 0)}, '
        f'pending={counts.get("pending", 0)})',
        f'- verifications: {summary.get("verification_count", 0)}',
    ]
    headline = (content.get('risk_summary') or {}).get('headline')
    if headline:
        lines.append(f'- report headline: {headline}')
    if context.task.status.value != TaskStatus.FAILED.value:
        lines.extend([
            '',
            'No dynamic run was executed unless --execute was passed; the task '
            'record contains no confirmed finding beyond the formal report.',
        ])
    lines.extend([
        '',
        'The canonical report is report.json, the same document served by '
        f'GET /api/tasks/{task_id}/report. No course Benchmark acceptance is '
        'inferred from this task.',
    ])
    return '\n'.join(lines) + '\n'


def run_pipeline(argv: list[str] | None = None, *, services: ApplicationServices | None = None) -> int:
    """Create one formal Task and export its official records."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    return asyncio.run(_run(args, services))


if __name__ == '__main__':
    raise SystemExit(run_pipeline())
