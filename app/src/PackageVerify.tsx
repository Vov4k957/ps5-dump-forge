import { useRef, useState, type ReactNode } from "react";
import { api, errorText, pick, type ConvertRequest, type JobId } from "./api";
import { PathLine } from "./common";
import { fix15Text } from "./fix15Text";
import { Icon } from "./icons";
import type { Action, Job } from "./jobs";

interface Props {
  switcher: ReactNode;
  jobs: Job[];
  dispatch: (action: Action) => void;
  onBuild: (path: string) => void;
  onExtract: (path: string) => void;
  onQueue: () => void;
}
export function PackageVerify(props: Props) {
  const t = fix15Text();
  const [path, setPath] = useState<string | null>(null);
  const [passcode, setPasscode] = useState("");
  const [defaultCode, setDefaultCode] = useState(true);
  const [full, setFull] = useState(true);
  const [id, setId] = useState<JobId | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const job = props.jobs.find(j => !j.remote && j.id === id);
  const pending = busy || !!job && !job.result;
  const result = job?.result;
  const report = result && "Ok" in result ? result.Ok : null;
  const playgo = report?.checks.find(line => line.startsWith("PlayGo:"));
  const counts = playgo?.match(/^PlayGo: (\d+) chunks, (\d+) scenarios$/);
  const checks = report?.checks ?? [];
  const modules = checks.find(line => line.startsWith("AMPR index / emulator modules: "))?.split(": ")[1];
  const emuFiles = [
    ...checks.filter(line => /^ampr_(assets|zstd)\.index: present/.test(line)).map(line => line.split(":")[0]),
    ...(modules && modules !== "absent" ? modules.split(", ") : []),
  ];
  const profileNotes = checks.flatMap(line => {
    if (line === "fix15 APP: keystone must be 96 bytes") return [t.keystone];
    if (line === "fix15 PlayGo: only chunk 0 has files") return [t.single];
    if (line.startsWith("fix15 SDK: ")) return [t.sdkDiff + " · " + line.slice("fix15 SDK: ".length)];
    return [];
  });
  const failure = result && "Err" in result ? result.Err : null;
  const valid = passcode === "" || /^[\x00-\x7f]{32}$/.test(passcode);
  async function select() {
    try {
      const next = await pick({ directory: false, extensions: ["pkg"], title: t.select });
      if (next) { setPath(next); setId(null); setPasscode(""); setError(""); }
    } catch (e) { setError(errorText(e)); }
  }
  async function start() {
    if (!path || !valid || pending || submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    const request: ConvertRequest = {
      source: path, output: "", format: "pkg", compression_threads: null,
      inner: null, remove_backport: false, full_verify: false, check_package: { full, ...(passcode && { passcode }) },
    };
    try {
      const id = await api.startJob(request);
      props.dispatch({ type: "started", id, request: { ...request, check_package: { full } } });
      setDefaultCode(passcode === "");
      setId(id);
      setPasscode("");
    } catch (e) { setError(errorText(e)); }
    finally { setBusy(false); submitting.current = false; }
  }
  return <section className="card storage-card">
    <div className="storage-head">{props.switcher}</div>
    <p className="note-line">{t.scope}</p>
    <div className="field"><button type="button" onClick={() => void select()} disabled={pending}>
      <Icon name="folder" /> {t.select}</button>{path && <PathLine path={path} />}</div>
    <fieldset className="fix15-modes" disabled={pending}><legend>{t.verify}</legend>
      {[false, true].map(value => <label key={String(value)}><input type="radio" name="pkg-check-mode"
        checked={full === value} onChange={() => setFull(value)} /> {value ? t.full : t.quick}</label>)}
    </fieldset>
    <details className="fix15-details"><summary>{t.optional}</summary>
      <label className="field">{t.passcode}<input type="password" autoComplete="off" maxLength={32}
        value={passcode} disabled={pending} aria-invalid={!valid} onChange={e => setPasscode(e.target.value)} />
        <small>{t.passwordHint}</small></label>
    </details>
    <div className="build-row"><button type="button" className="primary" onClick={() => void start()} disabled={!path || !valid || pending}>
      <Icon name="check" /> {t.start}</button>
      {id !== null && <button type="button" onClick={props.onQueue}>{t.queue}</button>}
    </div>
    <div aria-live="polite">
      {pending && <p className="note-line">{t.running}</p>}
      {report && <div className="fix15-result">
        <p><Icon name="check" /> {report.verify?.mode === "full" ? t.passed : t.formatPassed}</p>
        {counts ? <dl>
          <div><dt>{t.playgoChunks}</dt><dd>{counts[1]}</dd></div>
          <div><dt>{t.playgoScenarios}</dt><dd>{counts[2]}</dd></div>
        </dl> : playgo && <p>{t.incompleteMap}</p>}
        {modules && (emuFiles.length ? <>
          <p>{t.emuFiles}</p><ul>{emuFiles.map(name => <li key={name}><code>{name}</code></li>)}</ul>
        </> : <p>{t.noEmu}</p>)}
        {profileNotes.length > 0 && <aside>
          <strong>{t.profileNotes}</strong><ul>{profileNotes.map(note => <li key={note}>{note}</li>)}</ul>
        </aside>}
      </div>}
      {(failure || error) && <p className="note-line warn" role="alert">{failure || error}</p>}
    </div>
    {result && path && defaultCode && <div className="row wrap">
      <button type="button" onClick={() => props.onBuild(report?.output || path)}>{t.rebuild}</button>
      {report && <button type="button" onClick={() => props.onExtract(report.output || path)}>{t.extract}</button>}
    </div>}
  </section>;
}
