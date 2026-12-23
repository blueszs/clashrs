import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Radio, Server, ShieldAlert } from 'lucide-react';
import { diagnoseNetwork, getDnsStats, getProxyQuality, getWsUrl } from '../lib/api';
import type { CoreEvent, NetworkDiagnostic } from '../lib/api';
import { useWebSocket } from '../hooks/useWebSocket';
import { intlLocale, useI18n } from '../i18n';
import { formatBytes } from '../lib/utils';

function percent(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function bytes(value?: number): string {
  return value == null ? '—' : formatBytes(value);
}

function milliseconds(value?: number | null): string {
  return value == null ? '—' : `${value.toFixed(1)} ms`;
}

export function Diagnostics() {
  const { t, locale } = useI18n();
  const [host, setHost] = useState('example.com');
  const [port, setPort] = useState('443');
  const [network, setNetwork] = useState<'tcp' | 'udp'>('tcp');
  const [diagnostic, setDiagnostic] = useState<NetworkDiagnostic | null>(null);
  const [diagnosticError, setDiagnosticError] = useState('');
  const [checking, setChecking] = useState(false);
  const [events, setEvents] = useState<CoreEvent[]>([]);

  const { data: quality } = useQuery({ queryKey: ['proxy-quality'], queryFn: getProxyQuality, refetchInterval: 10000 });
  const { data: dns } = useQuery({ queryKey: ['dns-stats'], queryFn: getDnsStats, refetchInterval: 10000, retry: false });
  const wsUrl = getWsUrl('/ws/events');
  const { readyState } = useWebSocket<CoreEvent>(wsUrl, (event) => {
    if (typeof event.id !== 'number') return;
    setEvents((previous) => {
      if (previous.some((item) => item.runId === event.runId && item.id === event.id)) return previous;
      return [...previous, event].slice(-100);
    });
  });
  const rankedQuality = (quality?.proxies ?? []).filter((item) => !item.isGroup).sort((a, b) => {
    const score = (item: typeof a) => (item.successes + 1) / (item.sampleCount + 2);
    return score(b) - score(a) || b.sampleCount - a.sampleCount;
  });

  async function runDiagnostic(event: React.FormEvent) {
    event.preventDefault();
    const parsedPort = Number(port);
    if (!host.trim() || !Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) return;
    setChecking(true);
    setDiagnosticError('');
    try {
      setDiagnostic(await diagnoseNetwork(host.trim(), parsedPort, network));
    } catch (error) {
      setDiagnosticError(error instanceof Error ? error.message : String(error));
      setDiagnostic(null);
    } finally {
      setChecking(false);
    }
  }

  const cards = 'liquid-glass-card rounded-2xl p-4';
  const fieldStyle = { background: 'var(--color-input-bg)', border: '1px solid var(--color-border)', color: 'var(--color-text-primary)' };

  return (
    <div className="p-6 space-y-5">
      <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>{t('diagnostics.title')}</h1>

      <section className={cards}>
        <div className="flex items-center gap-2 mb-3"><Activity size={17} color="#0071e3" /><h2 className="font-semibold">{t('diagnostics.networkTitle')}</h2></div>
        <form onSubmit={runDiagnostic} className="flex flex-wrap gap-2">
          <input aria-label={t('diagnostics.host')} value={host} onChange={(e) => setHost(e.target.value)} className="flex-1 min-w-40 px-3 py-2 rounded-lg text-sm" style={fieldStyle} />
          <input aria-label={t('diagnostics.port')} type="number" min="1" max="65535" value={port} onChange={(e) => setPort(e.target.value)} className="w-24 px-3 py-2 rounded-lg text-sm" style={fieldStyle} />
          <select aria-label={t('diagnostics.network')} value={network} onChange={(e) => setNetwork(e.target.value as 'tcp' | 'udp')} className="px-3 py-2 rounded-lg text-sm" style={fieldStyle}>
            <option value="tcp">TCP</option><option value="udp">UDP</option>
          </select>
          <button disabled={checking || !host.trim()} className="px-4 py-2 rounded-lg text-sm font-medium text-white disabled:opacity-50" style={{ background: '#0071e3' }}>{checking ? t('diagnostics.checking') : t('diagnostics.runCheck')}</button>
        </form>
        {diagnosticError && <p className="mt-3 text-sm" style={{ color: '#ff3b30' }}>{diagnosticError}</p>}
        {diagnostic ? <div className="grid gap-2 mt-4 sm:grid-cols-3">{diagnostic.stages.map((stage) => (
          <div key={stage.name} className="rounded-xl p-3" style={{ background: 'var(--color-fill-subtle)' }}>
            <div className="flex justify-between gap-2 text-sm font-medium"><span>{stage.name.replaceAll('_', ' ')}</span><span>{stage.durationMs.toFixed(1)} ms</span></div>
            <div className="mt-1 text-xs" style={{ color: stage.status === 'failure' || stage.status === 'unhealthy' || stage.status === 'not_found' ? '#ff3b30' : stage.status === 'unknown' || stage.status === 'no_answer' ? 'var(--color-text-tertiary)' : '#34c759' }}>{stage.status}</div>
            {stage.address && <div className="mt-1 text-xs font-mono">{stage.address}</div>}
            {stage.target && <div className="mt-1 text-xs">{t('diagnostics.target')}: {stage.target}</div>}
            {stage.rule && <div className="mt-1 text-xs">{t('diagnostics.rule')}: {stage.rule.type} {stage.rule.payload}</div>}
            {stage.error && <div className="mt-1 text-xs break-words" style={{ color: '#ff3b30' }}>{stage.error}</div>}
          </div>
        ))}</div> : !diagnosticError && <p className="mt-3 text-sm" style={{ color: 'var(--color-text-tertiary)' }}>{t('diagnostics.noDiagnostic')}</p>}
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className={cards}>
          <div className="flex items-center gap-2 mb-3"><ShieldAlert size={17} color="#34c759" /><h2 className="font-semibold">{t('diagnostics.qualityTitle')}</h2></div>
          {rankedQuality.length > 0 ? <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead><tr style={{ color: 'var(--color-text-tertiary)' }}><th className="py-2">{t('diagnostics.proxy')}</th><th>{t('diagnostics.successRate')}</th><th>{t('diagnostics.samples')}</th><th>{t('diagnostics.connectTime')}</th><th>{t('diagnostics.firstResponse')}</th><th>{t('diagnostics.traffic')}</th><th>{t('diagnostics.activeConnections')}</th><th>{t('diagnostics.provider')}</th></tr></thead><tbody>{rankedQuality.map((item, index) => <tr key={item.proxyId} style={{ borderTop: '1px solid var(--color-separator-subtle)' }}><td className="py-2 pr-2 font-medium">{item.name}{index === 0 && item.sampleCount > 0 && <span className="ml-1.5 rounded-full px-1.5 py-0.5 text-[10px]" style={{ color: '#34c759', background: 'rgba(52,199,89,0.1)' }}>{t('diagnostics.recommended')}</span>}</td><td>{percent(item.successRate)}</td><td>{item.sampleCount}</td><td>{milliseconds(item.connectDurationMsAverage)}</td><td>{milliseconds(item.firstResponseMsAverage)}</td><td className="whitespace-nowrap">↑{bytes(item.uploadTotal)} ↓{bytes(item.downloadTotal)}</td><td>{item.activeConnections ?? '—'}</td><td>{item.provider ?? '-'}</td></tr>)}</tbody></table><p className="mt-2 text-[11px]" style={{ color: 'var(--color-text-tertiary)' }}>{t('diagnostics.recommendationBasis')}</p></div> : <p className="text-sm" style={{ color: 'var(--color-text-tertiary)' }}>{t('diagnostics.noQuality')}</p>}
        </section>
        <section className={cards}>
          <div className="flex items-center gap-2 mb-3"><Server size={17} color="#0071e3" /><h2 className="font-semibold">{t('diagnostics.dnsTitle')}</h2></div>
          {dns ? <>
            <div className="grid grid-cols-2 gap-3 text-sm">{[[t('diagnostics.queries'), dns.queries], [`A / AAAA / ${t('diagnostics.otherTypes')}`, dns.queriesByType ? `${dns.queriesByType.a} / ${dns.queriesByType.aaaa} / ${dns.queriesByType.other}` : '—'], [t('diagnostics.cacheHitRate'), percent(dns.cacheHitRate)], [t('diagnostics.upstream'), dns.upstreamQueries], [t('diagnostics.fallback'), dns.fallbackQueries], [t('diagnostics.upstreamTime'), milliseconds(dns.upstreamDurationMsAverage)], [t('diagnostics.upstreamPercentiles'), `${milliseconds(dns.upstreamDurationMsP50)} / ${milliseconds(dns.upstreamDurationMsP95)}`], [t('diagnostics.failures'), dns.failures], [t('diagnostics.attemptFailures'), dns.upstreamAttemptFailures ?? '—'], [t('diagnostics.timeouts'), dns.timeouts ?? '—'], ['NXDOMAIN / SERVFAIL', `${dns.nxdomain ?? '—'} / ${dns.servfail ?? '—'}`]].map(([label, value]) => <div key={String(label)} className="rounded-xl p-3" style={{ background: 'var(--color-fill-subtle)' }}><div className="text-xs" style={{ color: 'var(--color-text-tertiary)' }}>{label}</div><div className="mt-1 font-semibold">{value}</div></div>)}</div>
            {!!dns.upstreams?.length && <div className="mt-3 overflow-x-auto"><table className="w-full text-left text-xs"><thead><tr style={{ color: 'var(--color-text-tertiary)' }}><th className="py-2">{t('diagnostics.nameserver')}</th><th>{t('diagnostics.successRate')}</th><th>{t('diagnostics.upstreamTime')}</th><th>{t('diagnostics.timeouts')}</th></tr></thead><tbody>{dns.upstreams.map((upstream) => <tr key={upstream.name} style={{ borderTop: '1px solid var(--color-separator-subtle)' }}><td className="py-2 pr-2 font-mono break-all">{upstream.name}{[upstream.proxy, upstream.interface].filter(Boolean).map((via) => ` · ${via}`)}</td><td>{upstream.successRate == null ? '—' : percent(upstream.successRate)}</td><td>{milliseconds(upstream.durationMsAverage)}</td><td>{upstream.timeouts}</td></tr>)}</tbody></table></div>}
          </> : <p className="text-sm" style={{ color: 'var(--color-text-tertiary)' }}>{t('diagnostics.noDnsStats')}</p>}
        </section>
      </div>

      <section className={cards}>
        <div className="flex items-center gap-2 mb-3"><Radio size={17} color="#ff9500" /><h2 className="font-semibold">{t('diagnostics.eventsTitle')}</h2><span className="ml-auto text-xs" style={{ color: readyState === 'OPEN' ? '#34c759' : '#ff9500' }}>{readyState === 'OPEN' ? t('diagnostics.connected') : t('diagnostics.disconnected')}</span></div>
        {events.length === 0 ? <p className="text-sm" style={{ color: 'var(--color-text-tertiary)' }}>{t('diagnostics.waiting')}</p> : <div className="max-h-80 overflow-auto space-y-1">{[...events].reverse().map((event) => <div key={`${event.runId}-${event.id}`} className="flex flex-wrap gap-x-3 gap-y-1 py-2 text-xs" style={{ borderTop: '1px solid var(--color-separator-subtle)' }}><time className="font-mono" style={{ color: 'var(--color-text-tertiary)' }}>{new Date(event.timestamp).toLocaleTimeString(intlLocale(locale))}</time><span className="font-semibold" style={{ color: event.severity === 'error' ? '#ff3b30' : event.severity === 'warning' ? '#ff9500' : 'var(--color-text-primary)' }}>{event.type}</span><span style={{ color: 'var(--color-text-secondary)' }}>{event.source}</span><code className="break-all" style={{ color: 'var(--color-text-tertiary)' }}>{JSON.stringify(event.data)}</code></div>)}</div>}
      </section>
    </div>
  );
}
