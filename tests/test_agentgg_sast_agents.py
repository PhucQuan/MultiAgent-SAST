from pathlib import Path
from types import SimpleNamespace

from backend.orchestrator.engines import EngineRunner


def _target(tmp_path):
    target = tmp_path / 'target'
    target.mkdir(exist_ok=True)
    output = tmp_path / 'out'
    output.mkdir(exist_ok=True)
    (output / 'summary.md').write_text('**Files scanned:** 1\n', encoding='utf-8')
    return str(target)


def test_agentgg_includes_static_agents_and_preserves_default_categories(tmp_path, monkeypatch):
    agentgg = tmp_path / 'integrations' / 'agentgg'
    (agentgg / 'aegis-sast-agents').mkdir(parents=True)
    (agentgg / 'aegis-sast-agents' / 'sql.md').write_text('Review SQL', encoding='utf-8')
    (agentgg / 'package.json').write_text('{}', encoding='utf-8')
    catalog = agentgg / 'agentgg-home' / 'agentgg-agents' / 'agents'
    for name in ('auth', 'injection', 'deep'):
        (catalog / name).mkdir(parents=True)
    observed = {}

    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        observed['cwd'] = kwargs['cwd']
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(_target(tmp_path), str(tmp_path / 'out'))
    assert result.status == 'completed'
    templates = [observed['cmd'][i + 1] for i, token in enumerate(observed['cmd']) if token == '-t']
    assert templates == ['agents/auth/', 'agents/injection/', 'integrations/agentgg/aegis-sast-agents/']
    selection = result.metadata['skill_selection']
    assert selection['requested_templates'] == templates
    assert selection['local_skill_hashes']['sql.md'].startswith('sha256:')
    assert selection['loaded_by_agent_verified'] is False
    assert observed['cwd'] == str(tmp_path)


def test_agentgg_does_not_restrict_scan_when_official_catalog_missing(tmp_path, monkeypatch):
    agentgg = tmp_path / 'integrations' / 'agentgg'
    (agentgg / 'aegis-sast-agents').mkdir(parents=True)
    (agentgg / 'package.json').write_text('{}', encoding='utf-8')
    observed = {}

    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(_target(tmp_path), str(tmp_path / 'out'))
    assert '-t' not in observed['cmd']
    assert not result.metadata['skill_selection']['local_skill_hashes']


def test_agentgg_api_key_is_not_exposed_in_process_arguments(tmp_path, monkeypatch):
    agentgg = tmp_path / 'integrations' / 'agentgg'
    agentgg.mkdir(parents=True)
    (agentgg / 'package.json').write_text('{}', encoding='utf-8')
    observed = {}
    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        observed['env'] = kwargs['env']
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    EngineRunner(tmp_path).run_agentgg(_target(tmp_path), str(tmp_path / 'out'), api_key='test-secret')
    assert 'test-secret' not in observed['cmd']
    assert observed['env']['OPENAI_API_KEY'] == 'test-secret'


def test_agentgg_local_only_selects_project_agents(tmp_path, monkeypatch):
    agentgg = tmp_path / 'integrations' / 'agentgg'
    (agentgg / 'aegis-sast-agents').mkdir(parents=True)
    (agentgg / 'package.json').write_text('{}', encoding='utf-8')
    observed = {}
    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(_target(tmp_path), str(tmp_path / 'out'), local_sast_only=True)
    assert result.status == 'completed'
    assert result.metadata['skill_selection']['requested_templates'] == ['integrations/agentgg/aegis-sast-agents/']
    assert '--no-recon' in observed['cmd']
    assert observed['cmd'][observed['cmd'].index('--max-turns') + 1] == '6'


def test_agentgg_bounded_run_is_not_claimed_as_full_coverage(tmp_path, monkeypatch):
    agentgg = tmp_path / 'integrations' / 'agentgg'
    (agentgg / 'aegis-sast-agents').mkdir(parents=True)
    (agentgg / 'package.json').write_text('{}', encoding='utf-8')
    observed = {}
    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        observed['timeout'] = kwargs['timeout']
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(
        _target(tmp_path), str(tmp_path / 'out'), local_sast_only=True,
        timeout=75, max_batches=2, max_turns=1, concurrency=1)
    assert result.status == 'partial'
    assert result.metadata['batch_limit'] == 2 and observed['timeout'] == 75
    assert observed['cmd'][observed['cmd'].index('--concurrency') + 1] == '1'
    assert observed['cmd'][observed['cmd'].index('--max-batches') + 1] == '2'


def test_agentgg_full_coverage_disables_both_implicit_limits(tmp_path, monkeypatch):
    observed = {}
    def run(cmd, **kwargs):
        observed['cmd'] = cmd
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(
        _target(tmp_path), str(tmp_path / 'out'), full_coverage=True)
    assert result.status == 'completed'
    assert '--no-max-files-per-agent' in observed['cmd']
    assert '--no-max-batches' in observed['cmd']
    assert result.metadata['coverage_request'] == 'all_candidates'


def test_agentgg_failed_batches_are_partial_even_with_zero_exit(tmp_path, monkeypatch):
    def run(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout='  2 batch(es) failed; 1 candidate file(s) were not analyzed', stderr='')
    monkeypatch.setattr('backend.orchestrator.engines.subprocess.run', run)
    result = EngineRunner(tmp_path).run_agentgg(
        _target(tmp_path), str(tmp_path / 'out'), full_coverage=True)
    assert result.status == 'partial'
    assert 'batch thất bại' in result.error
