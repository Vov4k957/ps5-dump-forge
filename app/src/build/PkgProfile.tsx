import { fix15Text } from "../fix15Text";
import { Toggle } from "./fields";
import { defineStep, type DeriveCtx } from "./steps";

interface Profile {
  enabled: boolean;
  chunks: string;
  languages: string;
  sdk: string;
  plain: boolean;
  emptyUds: boolean;
}
const defaults: Profile = { enabled: false, chunks: "", languages: "", sdk: "", plain: true, emptyUds: true };
const direct = (c: DeriveCtx) => c.ins?.kind === "pkg";
const active = (c: DeriveCtx, s: Profile) => direct(c) || s.enabled;
const validCount = (v: string) => v === "" || (/^[0-9]+$/.test(v) && Number(v) >= 1 && Number(v) <= 800);

export const pkgProfileStep = defineStep<Profile>({
  id: "pkg-profile",
  title: () => fix15Text().profile,
  available: c => !!c.ins && c.format === "pkg" && !c.ins.patch && !c.ins.additional_content,
  initial: defaults,
  onSource: () => ({ ...defaults }),
  Body({ ctx, state, set }) {
    const t = fix15Text();
    return <>
      {direct(ctx) ? <p className="note-line">{t.layout}</p> :
        <Toggle label={t.enable} checked={state.enabled} onChange={enabled => set({ enabled })} tip={t.layout} />}
      {active(ctx, state) && <details className="fix15-details">
        <summary>{t.options}</summary>
        <div className="fix15-fields">
          <label>{t.chunks}<input type="number" inputMode="numeric" min={1} max={800}
            aria-invalid={!validCount(state.chunks)} value={state.chunks} placeholder="100"
            onChange={e => set({ chunks: e.target.value })} /><small>{t.chunkHint}</small></label>
          <label>{t.sdk}<select value={state.sdk} onChange={e => set({ sdk: e.target.value })}>
            <option value="">{t.auto}</option>
            {Array.from({ length: 13 }, (_, i) => <option key={i} value={i + 1}>{i + 1}.00</option>)}
          </select></label>
          <label className="fix15-wide">{t.languages}<input value={state.languages} placeholder="en-US, ru-RU"
            onChange={e => set({ languages: e.target.value })} /><small>{t.languageHint}</small></label>
          <div className="fix15-wide">
            <Toggle label={t.plain} checked={state.plain} onChange={plain => set({ plain })} tip={t.plainHint} />
            <Toggle label={t.uds} checked={state.emptyUds} onChange={emptyUds => set({ emptyUds })} tip={t.udsHint} />
          </div>
        </div>
      </details>}
    </>;
  },
  request(c, s, req) {
    if (!active(c, s)) return req;
    return { ...req, package_metadata: {
      ...(s.chunks && { playgo_chunks: Number(s.chunks) }),
      ...(s.languages.trim() && { playgo_languages: s.languages.trim() }),
      ...(s.sdk && { sdk_major: Number(s.sdk) }), plain_assets: s.plain, empty_uds: s.emptyUds,
    } };
  },
  findings: (c, s) => active(c, s) && !validCount(s.chunks) ? [fix15Text().invalid] : [],
  summary: (c, s) => active(c, s) ? [{ text: fix15Text().profile }] : [],
});
