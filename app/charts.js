'use client';
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

export const LEVEL = {
  confirmado: { label: 'Ameaça confirmada', color: '#d03b3b', icon: '✕' },
  alto: { label: 'Risco alto', color: '#ec835a', icon: '▲' },
  atencao: { label: 'Atenção', color: '#fab219', icon: '!' },
  baixo: { label: 'Sem indícios fortes', color: '#0ca30c', icon: '✓' },
};

export const Badge = ({ level }) => (
  <span className="badge"><i style={{ background: LEVEL[level].color }}>{LEVEL[level].icon}</i>{LEVEL[level].label}</span>
);

export function Gauge({ value, level }) {
  return (
    <svg viewBox="0 0 120 120" width="132" height="132" role="img" aria-label={`Pontuação de risco ${value} de 100`}>
      <circle cx="60" cy="60" r="50" fill="none" stroke="var(--line)" strokeWidth="11" />
      <circle cx="60" cy="60" r="50" fill="none" stroke={LEVEL[level].color} strokeWidth="11" pathLength="100"
        strokeDasharray={`${value} 100`} transform="rotate(-90 60 60)" />
      <text x="60" y="66" textAnchor="middle" className="gauge-n">{value}</text>
      <text x="60" y="84" textAnchor="middle" className="gauge-u">de 100</text>
    </svg>
  );
}

export function Donut({ count, total }) {
  const data = Object.entries(LEVEL).map(([id, l]) => ({ name: l.label, value: count(id), color: l.color, id })).filter((d) => d.value);
  return (
    <figure className="panel">
      <figcaption>Distribuição de risco</figcaption>
      <div className="donut">
        <ResponsiveContainer width="100%" height={200}>
          <PieChart>
            <Pie data={data} dataKey="value" innerRadius={62} outerRadius={90} stroke="var(--panel)" strokeWidth={2} isAnimationActive={false}>
              {data.map((d) => <Cell key={d.id} fill={d.color} />)}
            </Pie>
            <Tooltip />
          </PieChart>
        </ResponsiveContainer>
        <strong>{total}<span>apps</span></strong>
      </div>
      <ul className="keys">{data.map((d) => <li key={d.id}><Badge level={d.id} /><b>{d.value}</b></li>)}</ul>
    </figure>
  );
}

export function HBars({ data, title, empty, colorOf, labelWidth = 190 }) {
  return (
    <figure className="panel">
      <figcaption>{title}</figcaption>
      {data.length === 0 ? <p className="muted">{empty}</p> : (
        <ResponsiveContainer width="100%" height={data.length * 30 + 10}>
          <BarChart data={data} layout="vertical" margin={{ left: 0, right: 36 }}>
            <XAxis type="number" hide />
            <YAxis type="category" dataKey="name" width={labelWidth} tickLine={false} axisLine={{ stroke: 'var(--line)' }} tick={{ fontSize: 12, fill: 'var(--muted)' }} interval={0}
              tickFormatter={(v) => (v.length > labelWidth / 6.5 ? `…${v.slice(1 - Math.floor(labelWidth / 6.5))}` : v)} />
            <Tooltip cursor={{ fill: 'var(--tint)' }} formatter={(v) => [v, 'Total']} />
            <Bar dataKey="value" barSize={14} radius={[0, 4, 4, 0]} isAnimationActive={false} label={{ position: 'right', fontSize: 12, fill: 'var(--ink)' }}>
              {data.map((d) => <Cell key={d.name} fill={colorOf?.(d) ?? '#2a78d6'} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </figure>
  );
}
