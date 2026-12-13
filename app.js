const page = document.querySelector('#page');
const modal = document.querySelector('#modal');
const toastEl = document.querySelector('.toast');
let toastTimer;
let scanTimer;
let currentRoute = 'home';
let scanSource = 'https://github.com/velora/fast-file-converter';
let liveReport = null;
let reportSnapshot = false;
let activeSampleKey = 'yes';
let activeZipFile = null;
const SUPPORTED_STACKS = ['Python','JavaScript','TypeScript','Java','Go','Rust','C#','PHP','Ruby','C++','C','Kotlin','Swift','Dart','Shell'];
const SAMPLE_REPORT_PATHS = {yes:'/demo/distributed-ai-inference-cloud.json',no:'/demo/owasp-nodegoat.json'};
const HISTORY_KEY = 'trustpull.scanHistory.v1';
const LEGACY_HISTORY_KEY = 'repolens.scanHistory.v1';
const logo = `<span class="brand-mark"><svg viewBox="0 0 40 40" aria-hidden="true"><path d="M20 3 33 8v10c0 8-5 14-13 19C12 32 7 26 7 18V8l13-5Z" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round"/><path d="m14 20 4 4 8-9" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg></span>`;

function escapeHTML(value) { return String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char])); }
function getHistory() { try { const saved=localStorage.getItem(HISTORY_KEY);const legacy=saved===null?localStorage.getItem(LEGACY_HISTORY_KEY):null;const data=JSON.parse(saved??legacy??'[]');if(legacy!==null&&Array.isArray(data))localStorage.setItem(HISTORY_KEY,JSON.stringify(data));return Array.isArray(data)?data:[] } catch { return [] } }
function saveReport(report) { const history=getHistory().filter(item=>item.repository?.full_name!==report.repository?.full_name);history.unshift(report);localStorage.setItem(HISTORY_KEY,JSON.stringify(history.slice(0,30))); }

function projectContextMarkup(fit) {
  const selected=new Set((Array.isArray(fit.stack_match)?fit.stack_match:[]).map(item=>item.stack));
  const options=SUPPORTED_STACKS.map(name=>`<label class="stack-option"><input type="checkbox" value="${name}"${selected.has(name)?' checked':''}/><span>${name}</span></label>`).join('');
  const label=selected.size?`${selected.size} language${selected.size===1?'':'s'} selected`:'Choose languages';
  return `<div class="report-context"><div class="report-context-head"><strong>Add project context</strong><span>Optional</span></div><form id="report-context-form"><label class="field-label" for="report-project-goal">Why are you building this? What should this repo help you do?</label><input id="report-project-goal" class="text-input" maxlength="180" placeholder="Describe your project goal" value="${escapeHTML(fit.goal||'')}"/><div class="stack-picker report-stack-picker"><button type="button" class="stack-picker-toggle" data-stack-toggle aria-expanded="false"><span id="report-stack-label">${label}</span><span aria-hidden="true">⌄</span></button><div class="stack-picker-menu" id="report-stack-options" hidden><input class="stack-search" type="search" placeholder="Search languages…" aria-label="Search languages"/><div class="stack-picker-options">${options}</div><p class="stack-picker-help">Select every language used in your project. The report checks repository evidence; it does not prove compatibility.</p></div></div><button class="button button-dark" type="submit">Get AI suggestions <span>→</span></button><div id="project-advice-result" aria-live="polite"></div><small>Uses your project goal, selected languages, and this scan report. AI suggestions require a model configured on the server; repository source files are not sent.</small></form></div>`;
}

function buildReportView(report, snapshot = false) {
 const repo=report.repository||{};const findings=report.findings||[];const fit=report.fit||{};const recommendation=report.install_recommendation||{decision:(report.counts?.high||report.counts?.review)?'review':'incomplete',title:(report.counts?.high||report.counts?.review)?'Review the findings first':'Can’t decide — report is incomplete',reason:'This saved report predates the install guidance and may not include complete coverage metadata.'};const recommendationMarkup=`<section class="install-guidance install-guidance-${recommendation.decision==='yes'?'yes':recommendation.decision==='incomplete'?'incomplete':'no'}"><div class="install-guidance-icon" aria-hidden="true">${recommendation.decision==='yes'?'✓':recommendation.decision==='incomplete'?'?':'!'}</div><div><span class="install-guidance-kicker">TRUSTPULL INSTALL GUIDANCE</span><h2>${escapeHTML(recommendation.title)}</h2><p>${escapeHTML(recommendation.reason)}</p><small>Based on the checks and coverage shown below. This is decision support, not a guarantee; inspect the evidence before installing or running code.</small></div></section>`;
 const evidenceUrl=item=>{const sha=report.layers?.commit_sha;const full=repo.full_name;if(!sha||!full||!item.path||['repository root','inspected files','GitHub repository metadata','dependency analysis','OpenSSF Scorecard published result','Repository-level ML model','repository file index'].includes(item.path))return '';const line=item.evidence?.match(/\bline\s+(\d+)\b/i)?.[1];return `https://github.com/${full.split('/').map(encodeURIComponent).join('/')}/blob/${encodeURIComponent(sha)}/${String(item.path).split('/').map(encodeURIComponent).join('/')}${line?`#L${line}`:''}`;};
 const severityClass=s=>s==='high'?'high':s==='info'?'info':'';const label=s=>s==='high'?'HIGH ATTENTION':s==='info'?'INFO':'REVIEW';
 const findingCounts={high:findings.filter(x=>x.severity==='high').length,review:findings.filter(x=>x.severity==='review').length,info:findings.filter(x=>x.severity==='info').length};const findingTotal=findings.length;const severityWidth=n=>findingTotal?`${Math.round(n/findingTotal*100)}%`:'0%';const findingCards=findings.map(item=>{const searchText=[item.title,item.detail,item.path,item.evidence].join(' ').toLowerCase();const ruleId=item.rule_id||item.title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);return `<article class="finding-card" data-finding-card data-severity="${escapeHTML(item.severity)}" data-search="${escapeHTML(searchText)}"><div class="finding-head"><i class="severity ${severityClass(item.severity)}"></i><strong>${escapeHTML(item.title)}</strong><span class="severity-label ${item.severity==='high'?'high-text':item.severity==='info'?'info-text':''}">${label(item.severity)}</span></div><p class="finding-desc">${escapeHTML(item.detail)}</p><div class="evidence-code"><span class="finding-rule-id">Rule: ${escapeHTML(ruleId)}</span><br/>${escapeHTML(item.path)}${item.evidence?`<br/>${escapeHTML(item.evidence)}`:''}${evidenceUrl(item)?`<br/><a href="${escapeHTML(evidenceUrl(item))}" target="_blank" rel="noopener noreferrer">View at analyzed commit ↗</a>`:''}</div><details class="finding-inspection"><summary>Investigation checklist</summary><ul><li>Open the cited file at the analyzed commit and inspect nearby lines.</li><li>Trace where the value or command comes from and whether it can be controlled by untrusted input.</li><li>Compare the behavior with the project's documented purpose before deciding whether it is expected.</li></ul></details></article>`}).join('');
 const freshness=fit.maintenance==='archived'?'Archived':fit.maintenance==null?'Not rated':fit.maintenance==='recent'?'Pushed within 90 days':fit.maintenance==='within_year'?'Pushed within a year':fit.maintenance==='within_two_years'?'Pushed within two years':'Last push was over two years ago';const stackStatuses=Array.isArray(fit.stack_match)&&fit.stack_match.length?fit.stack_match.map(item=>`${escapeHTML(item.stack)}: ${item.status==='primary_language_matches'?'primary language matches':item.status==='source_files_found'?`${item.files_found} source files found`:item.status==='no_matching_source_seen'?'no matching source seen':'unknown'}`).join(' · '):'Not specified';const layers=report.layers||{};const coverageText=`${report.files_inspected||0} files inspected of ${layers.candidate_files??report.files_inspected??0} eligible · ${((layers.bytes_inspected||0)/1048576).toFixed(2)} MB${layers.coverage_limited?' · coverage incomplete':''}${layers.candidate_files_omitted?` · ${layers.candidate_files_omitted} candidates beyond file cap`:''}${layers.file_read_failures?` · ${layers.file_read_failures} file read failures`:''}${layers.commit_sha?` · commit ${String(layers.commit_sha).slice(0,12)}`:''}`;const osvStatus=['complete','limited'].includes(layers.osv_advisories)?`${layers.matched_advisories||0} matches across ${layers.exact_dependency_versions_checked||0} checked of ${layers.dependency_versions_seen??layers.exact_dependency_versions_checked??0} pinned versions${layers.dependency_versions_omitted?` · ${layers.dependency_versions_omitted} omitted by query cap`:''}${layers.osv_advisories==='limited'?' · advisory results capped':''}`:layers.osv_advisories==='unavailable'?'Unavailable — no advisory result claimed':'No supported pinned dependency lockfile found';const sc=layers.scorecard||{};const ml=layers.ml_model||{};const mlStatus=ml.status==='experimental_scored'?`${(Number(ml.score||0)*100).toFixed(1)}% experimental score · ${ml.files_scored||0} supported files · threshold ${(Number(ml.threshold||0.5)*100).toFixed(0)}%`:ml.status==='unsupported_language_or_no_code'?'No supported Python/JavaScript source found':ml.status==='model_error'?'Model unavailable because the artifact could not be loaded':'Unavailable · model artifact not deployed';const scorecardStatus=sc.status==='published'?`${sc.score===-1?'inconclusive':`${sc.score??'inconclusive'}/10`} · ${sc.date||'date unknown'} · ${sc.checks?.length||0} checks shown`:sc.status==='not_published'?'No published result found':sc.status==='unavailable'?'Unavailable · no result claimed':sc.status==='not_applicable'?'Not applicable to ZIP uploads':'Invalid or unsupported response';const layerMarkup=`<div class="layer-row"><b>Repository metadata and file review</b><span>${escapeHTML(coverageText)}</span></div><div class="layer-row"><b>Static secret, script, workflow, and code-pattern checks</b><span>Ran · signals require human review</span></div><div class="layer-row"><b>OSV exact-version advisories</b><span>${escapeHTML(osvStatus)}</span></div><div class="layer-row"><b>OpenSSF Scorecard published supply-chain result</b><span>${escapeHTML(scorecardStatus)}</span></div><div class="layer-row"><b>GitHub security alerts</b><span>Not queried · availability and visibility vary by feature and repository access</span></div><div class="layer-row"><b>Experimental Python / JavaScript model</b><span>${escapeHTML(mlStatus)}</span></div><div class="layer-row"><b>Malware sandbox</b><span>Not used · repository code was not executed</span></div>`;
 return `<div class="page-wrap"><div class="report-top"><div><div class="page-kicker">${snapshot ? 'STORED SAMPLE REPORT' : 'PUBLIC REPOSITORY REVIEW'}</div><h1 class="page-title">${escapeHTML(repo.full_name||'Repository report')}</h1><p class="report-id">${escapeHTML(repo.description||'No repository description')} · ${escapeHTML(repo.language||'Unknown language')} · ${escapeHTML(repo.license||'No license detected')}</p></div><div class="report-actions"><button class="button button-outline" data-route="home">← New review</button><button class="button button-outline" data-action="print-report">Print / Save PDF</button><button class="button button-dark" data-action="download-report">Download JSON</button></div></div>${recommendationMarkup}<div class="demo-callout">${snapshot ? `Stored sample captured ${escapeHTML(new Date(report.scanned_at).toLocaleDateString())} at commit ${escapeHTML(String(layers.commit_sha||'').slice(0,12))}; the repository may have changed since then. Re-scan for current results. ` : ''}Static analysis only: no repository code was executed. Findings are signals to investigate, not a malware verdict or a guarantee that the project is safe.</div><div class="report-live-meta"><span class="chip">★ ${Number(repo.stars||0).toLocaleString()} stars</span><span class="chip">⑂ ${Number(repo.forks||0).toLocaleString()} forks</span><span class="chip">${report.files_inspected||0} text files inspected</span><span class="chip">Scanned · ${escapeHTML(new Date(report.scanned_at).toLocaleString())}</span></div>${layers.commit_sha||report.scan_id?`<div class="report-live-meta">${layers.commit_sha?`<span class="chip">Analyzed commit · ${escapeHTML(layers.commit_sha)}</span>`:''}${report.scan_id?`<span class="chip">Scan ${escapeHTML(report.scan_id.slice(0,8))} · scanner ${escapeHTML(report.scanner_version||'unknown')}</span>`:''}</div>`:''}<div class="report-grid"><div><section class="content-card risk-card"><div class="risk-card-top"><div class="signal-count"><strong>${findingTotal}</strong><span>total findings</span></div><div class="risk-heading"><h2>${escapeHTML(report.verdict||'Review signals')}</h2><p>Each item below is evidence to inspect, not a probability or safety score.</p></div></div><div class="severity-overview"><div class="severity-overview-head"><strong>What the scan found</strong><span>${report.files_inspected||0} files checked</span></div><div class="severity-bar" role="img" aria-label="${findingCounts.high} high attention, ${findingCounts.review} review, ${findingCounts.info} informational findings"><i class="bar-high" style="width:${severityWidth(findingCounts.high)}"></i><i class="bar-review" style="width:${severityWidth(findingCounts.review)}"></i><i class="bar-info" style="width:${severityWidth(findingCounts.info)}"></i></div><div class="severity-legend"><div class="legend-high"><i></i><span><b>${findingCounts.high} High attention</b><small>Check these first</small></span></div><div class="legend-review"><i></i><span><b>${findingCounts.review} Review</b><small>Inspect the evidence</small></span></div><div class="legend-info"><i></i><span><b>${findingCounts.info} Info</b><small>Context only</small></span></div></div></div><div class="risk-disclaimer"><strong>How to read this:</strong> severity helps prioritize manual review. A finding is not proof of malware, and no findings cannot guarantee safety. Check the linked code and dependency evidence before running it.</div><div class="report-stat-grid"><div class="report-stat"><strong>${findings.length}</strong><span>Findings</span></div><div class="report-stat"><strong>${report.files_inspected||0}</strong><span>Files inspected</span></div><div class="report-stat"><strong>${repo.open_issues||0}</strong><span>Open issues</span></div></div></section><section class="content-card report-card" style="margin-top:14px"><div class="findings-heading"><h3>Evidence to review</h3><span class="finding-total">${findings.length} items · filter to focus</span></div><p class="findings-guide">Start with <b>High attention</b>, then review each item’s file, evidence, and source link. “Info” entries provide context.</p><div class="findings-toolbar"><input id="findings-search" type="search" aria-label="Search findings" placeholder="Search title, file, or evidence"><div class="finding-filters" role="group" aria-label="Filter findings"><button type="button" class="active" aria-pressed="true" data-finding-filter="all">All ${findings.length}</button><button type="button" aria-pressed="false" data-finding-filter="high">High ${findingCounts.high}</button><button type="button" aria-pressed="false" data-finding-filter="review">Review ${findingCounts.review}</button><button type="button" aria-pressed="false" data-finding-filter="info">Info ${findingCounts.info}</button></div></div><p id="findings-result-count" class="findings-result-count">Showing ${findings.length} of ${findings.length} findings</p><div id="findings-list">${findingCards}</div><p id="findings-empty-state" class="findings-empty-state" hidden>No findings match these filters. Try another word or severity.</p></section><section class="content-card report-card" style="margin-top:14px"><h3>Security layers and coverage</h3><div class="security-layers">${layerMarkup}</div><p class="finding-desc">${(report.checks||[]).map(escapeHTML).join(' · ')}</p><div class="fit-tip">${(report.limitations||[]).map(escapeHTML).join(' ')}</div></section></div><div><section class="content-card fit-score-card"><div class="fit-score-top"><strong>Why this repo for your project?</strong><span class="fit-score">Evidence only</span></div>${projectContextMarkup(fit)}<p class="report-id">${escapeHTML(fit.goal||'No project goal provided')} · your stack: ${escapeHTML(fit.stack||'Not specified')}</p><div class="fit-factor"><div class="fit-factor-head"><span>Goal words found in README/description</span><b>${fit.purpose_match==null?'Add a goal':`${fit.purpose_match}% overlap`}</b></div><div class="bar green"><i style="width:${fit.purpose_match??0}%"></i></div></div><div class="fit-factor"><div class="fit-factor-head"><span>Requested stack evidence</span><b>${stackStatuses} · repository primary language: ${escapeHTML(repo.language||'unknown')}</b></div></div><div class="fit-factor"><div class="fit-factor-head"><span>Maintenance signal</span><b>${freshness}</b></div></div><div class="fit-recommendations"><h4>Evidence-based starting points</h4><ul>${(fit.recommendations||[]).map(item=>`<li>${escapeHTML(item)}</li>`).join('')||'<li>Add a project goal and choose languages in the context controls above to tailor these suggestions.</li>'}</ul></div><details class="fit-method"><summary>Why these suggestions?</summary><p>${(fit.evidence||[]).map(escapeHTML).join(' ')} ${escapeHTML(fit.scoring_method||'')} This is a transparent evidence-based heuristic, not a trained conversational model. No combined compatibility score is claimed.</p></details></section><section class="content-card report-card" style="margin-top:14px"><h3>Repository links</h3><p class="finding-desc">Default branch: ${escapeHTML(repo.default_branch||'unknown')}<br/>Last push: ${escapeHTML(repo.pushed_at||'unknown')}</p><a class="button button-outline" style="width:100%;margin-top:10px" href="${escapeHTML(repo.url||'#')}" target="_blank" rel="noopener noreferrer">Open on GitHub ↗</a></section></div></div></div>`;
}

function showToast(message) {
  toastEl.textContent = message;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 2800);
}

function downloadReport() {
  if (!liveReport) return showToast('Run a repository scan before exporting a report.');
  const filename=(liveReport.repository?.full_name||'trustpull-report').toLowerCase().replace(/[^a-z0-9._-]+/g,'-');
  const data={product:'TrustPull',format_version:1,exported_at:new Date().toISOString(),notice:'Static analysis signals only. This report is not a malware verdict or safety guarantee.',report:liveReport};
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
  const link=document.createElement('a');link.href=url;link.download=`${filename}-trustpull-report.json`;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  showToast('Report downloaded as JSON.');
}

function homepageSnapshotMarkup(report, sampleKey) {
  const repo=report.repository||{};
  const decision=report.install_recommendation?.decision==='yes'?'YES':'NO';
  const accessibleLabel=`${decision} stored scan screenshot for ${repo.full_name||'repository'}; open the full scan report`;
  return `<figure class="scan-shot scan-shot-${sampleKey}"><button type="button" class="scan-shot-open" data-open-sample="${sampleKey}" aria-label="${escapeHTML(accessibleLabel)}"><img src="/screenshots/trustpull-sample-${sampleKey}.png" alt="${escapeHTML(decision+' scan result for '+(repo.full_name||'repository'))}"/><span class="scan-shot-label">${decision} · ${escapeHTML(repo.full_name||'Repository')}</span><span class="scan-shot-link">Open full report →</span></button></figure>`;
}

async function loadHomepageSnapshots() {
  const slot=document.querySelector('#homepage-scan-snapshot');if(!slot)return;
  try {
    const entries=await Promise.all(Object.entries(SAMPLE_REPORT_PATHS).map(async([key,path])=>{const response=await fetch(path,{cache:'force-cache'});if(!response.ok)throw new Error('Saved report unavailable');return [key,await response.json()]}));
    const reports=Object.fromEntries(entries);
    slot.innerHTML=`<div class="scan-collage-heading"><span>TWO REAL SCAN REPORTS</span><small>Saved static scans · select either card to inspect its full evidence</small></div><div class="scan-collage">${homepageSnapshotMarkup(reports.yes,'yes')}${homepageSnapshotMarkup(reports.no,'no')}</div>`;
  } catch {slot.innerHTML='<div class="snapshot-content"><p class="snapshot-footnote">The saved scan reports are temporarily unavailable. Use the repository scan form for a current review.</p></div>';}
}

function homeView() {
  return `<section class="hero" id="top"><div class="hero-copy"><div class="eyebrow"><i class="eyebrow-dot"></i> YOUR PRE-INSTALL SANITY CHECK</div><h1>Know what you're<br/>bringing into <em>your project.</em></h1><p>Get a clearer picture of a GitHub repository before you install, build, or run it. Understand the risks, the fit, and the things worth a closer look.</p><form class="scan-card" id="scan-form"><label class="visually-hidden" for="repo-url">GitHub repository URL</label><input id="repo-url" type="url" value="" placeholder="Paste a public GitHub repository URL" autocomplete="url" required/><button class="button button-dark" type="submit">Check this repo <span>→</span></button></form><input class="visually-hidden" type="file" id="zip-input" accept=".zip,application/zip"/><div class="input-alternatives"><button type="button" id="zip-upload-open" class="alt-action">⇧ <span>Upload ZIP</span></button><span class="alt-divider">or</span><button type="button" class="alt-action" data-action="connect-github">◉ <span>Connect GitHub</span></button><span id="upload-name" class="upload-name"></span></div><div class="scan-meta"><span>✦</span> Demo preview · no code is scanned or uploaded here</div><div class="trust-row"><span><b class="trust-icon">◉</b> Evidence-led findings</span><span><b class="trust-icon">⌁</b> Clear, plain-English guidance</span></div><div id="scan-progress-slot"></div></div><div class="hero-visual"><div class="visual-glow"></div><div id="homepage-scan-snapshot"><div class="snapshot-loading">Loading saved scan reports…</div></div></div></div></div></section>
    <section class="section section-soft" id="how"><div class="section-inner"><div class="section-heading"><div class="eyebrow">A LITTLE MORE CONTEXT. A LOT LESS GUESSWORK.</div><h2>More than a green checkmark.</h2><p>A repository can look useful and still deserve a closer look. TrustPull is designed to show the evidence and help you decide what to do next.</p></div><div class="feature-grid"><article class="feature-card"><div class="feature-icon">⌕</div><h3>Understand the risk signals</h3><p>See findings tied to specific workflow files, install scripts, credential-like strings, and maintenance metadata. Review the evidence instead of trusting a mystery score.</p></article><article class="feature-card"><div class="feature-icon">⌁</div><h3>Check the project fit</h3><p>Tell us what you are building and your tech stack. See compatibility, maintenance signals, and possible overlap before adding another dependency.</p></article><article class="feature-card"><div class="feature-icon">◉</div><h3>Open the report on GitHub</h3><p>Use the browser extension to review a public repository beside the GitHub page, without losing your place.</p></article></div></div></section>
    <section class="section"><div class="section-inner"><div class="section-heading"><div class="eyebrow">HOW IT WORKS</div><h2>A useful second opinion in three steps.</h2><p>Built for the moment before you trust a repository with your machine or your project.</p></div><div class="steps-grid"><div class="step"><h3>Choose a repository</h3><p>Paste a public GitHub link, upload a ZIP, or open the repo in GitHub and use the extension.</p></div><div class="step"><h3>Review the evidence</h3><p>See the files and project signals that deserve attention, with plain-language explanations.</p></div><div class="step"><h3>Decide with context</h3><p>Compare the repo with your project goal and stack before installing, building, or running it.</p></div></div></div></section>
    <section class="section" id="fit"><div class="section-inner"><div class="fit-preview"><div class="fit-copy"><div class="eyebrow">PROJECT FIT · EVIDENCE BASED</div><h2>Does this repo fit<br/>what you're building?</h2><p>Tell TrustPull what you need and choose every language in your project. The report compares that context with the repository’s public metadata and inspected files, then gives specific checks to do next.</p><div class="fit-chips"><span class="chip">Purpose overlap</span><span class="chip">Language evidence</span><span class="chip">Maintenance context</span></div><button class="button button-dark" style="margin-top:18px" data-scroll="top">Check a repository <span>→</span></button></div><div class="fit-card"><div class="fit-card-head"><strong>What the report can tell you</strong><span class="match-badge">Evidence only</span></div><div class="fit-evidence-row"><b>Purpose</b><span>Exact words found in repository description or README</span></div><div class="fit-evidence-row"><b>Stack</b><span>GitHub primary language and inspected source-file extensions</span></div><div class="fit-evidence-row"><b>Maintenance</b><span>Archived status and last-push date, not maintainer quality</span></div><div class="soft-warning">Optional AI advice can explain these signals and suggest next steps when the server model is configured. Neither the language clues nor AI advice proves a repository is necessary, compatible, or safe.</div></div></div></div></section>
    <section class="section"><div class="section-inner"><div class="cta-band"><div><h2>Take a closer look before you run it.</h2><p>Try the sample report or preview the extension in your browser workflow.</p></div><button class="button" data-action="show-real-demo">Explore the sample report <span>→</span></button></div></div></section>`;
}

function dashboardView() {
  return `<div class="page-wrap"><div class="page-header-row"><div><div class="page-kicker">${logo} WORKSPACE PREVIEW</div><h1 class="page-title">Your repository desk.</h1><p class="page-subtitle">A calm place to review recent scans and keep the repos you care about in view. All entries below are sample data.</p></div><button class="button button-dark" data-route="home">＋ New scan</button></div><div class="demo-callout">Demo workspace · the scan history and findings below are illustrative and are not connected to GitHub.</div><div class="dashboard-grid" style="margin-top:18px"><section class="content-card dash-main"><div class="card-head"><h3>Recent repository reviews</h3><a href="#" class="tiny-link" data-action="show-real-demo">View real scan report →</a></div><div class="repo-scan-row"><span class="repo-glyph">⌘</span><div class="repo-row-copy"><strong>velora / fast-file-converter</strong><small>Sample scan · Public repository · reviewed just now</small></div><span class="status-pill">Review advised</span></div><div class="repo-scan-row"><span class="repo-glyph">⌘</span><div class="repo-row-copy"><strong>studiofern / image-kit</strong><small>Sample scan · Public repository · yesterday</small></div><span class="status-pill status-low">Few signals</span></div><div class="repo-scan-row"><span class="repo-glyph">⌘</span><div class="repo-row-copy"><strong>northstar / csv-toolbox</strong><small>Sample scan · Public repository · 3 days ago</small></div><span class="status-pill">Review advised</span></div></section><aside class="content-card dash-side"><div class="card-head"><h3>Your plan</h3><span class="chip">Preview</span></div><div class="limit-number">Free</div><div class="limit-sub">No trial account is active</div><div class="plan-label"><span>Account status</span><b>Free preview</b></div><div class="dash-note">Sign in or create an account to start. Paid plans and account-linked reports are not active yet.</div><button class="button button-outline" style="width:100%;margin-top:14px" data-route="pricing">Compare plans</button></aside></div><div class="content-card" style="margin-top:18px;padding:20px"><div class="card-head"><h3>Quick start</h3><span class="tiny-link">Three ways to review a repo</span></div><div class="feature-grid"><article class="feature-card"><div class="feature-icon">↗</div><h3>Paste a GitHub URL</h3><p>Start from a public repository link.</p><button class="tiny-link" data-route="home" style="border:0;background:none;padding:0;margin-top:12px;cursor:pointer">Open scanner →</button></article><article class="feature-card"><div class="feature-icon">⇧</div><h3>Upload a ZIP</h3><p>Preview the upload flow for a local project archive.</p><button class="tiny-link" data-route="home" style="border:0;background:none;padding:0;margin-top:12px;cursor:pointer">See upload option →</button></article><article class="feature-card"><div class="feature-icon">◉</div><h3>Use the extension</h3><p>Open the mock report beside a GitHub page.</p><button class="tiny-link" data-route="extension" style="border:0;background:none;padding:0;margin-top:12px;cursor:pointer">Preview extension →</button></article></div></div></div>`;
}

function extensionView() {
 return `<div class="page-wrap"><div class="extension-layout"><div class="extension-copy"><div class="page-kicker">${logo} TRUSTPULL FOR YOUR BROWSER</div><h1 class="page-title">Stay on GitHub.<br/>See the signals.</h1><p class="page-subtitle">Open the TrustPull panel from a repository page to review a sample risk report and project-fit context without switching tabs.</p><div class="browser-list"><span class="browser-chip">◉ Chrome</span><span class="browser-chip">◉ Edge</span><span class="browser-chip">◉ Firefox</span><span class="browser-chip">◉ Safari</span></div><button class="button button-dark" data-action="show-real-demo">Explore the panel demo <span>→</span></button><p class="compat-note"><b>Browser UI varies:</b> Chrome and Edge use a side panel, Firefox uses its native sidebar, and Safari uses a toolbar pop-up. The standalone Chromium extension prototype connects to this API; set its deployed API origin before publishing.</p><div class="demo-callout" style="margin-top:13px">Extension UI preview · no browser permissions are requested and no scan runs.</div></div><div class="browser-preview"><div class="mock-browser-bar"><i class="window-dot"></i><i class="window-dot"></i><i class="window-dot"></i><div class="mock-address">github.com/velora/fast-file-converter</div></div><div class="mock-github"><div class="mock-gh-page"><div class="gh-topline">GitHub　　Product　Solutions　Open Source　Search</div><div class="gh-breadcrumb">⌂ &nbsp;<b>velora</b> / fast-file-converter <span class="chip">Public</span></div><div class="gh-page-title">velora / fast-file-converter</div><div class="gh-page-text">A tiny utility to convert files from the command line.<br/>Built with Node.js · Updated 3 weeks ago</div><div class="mock-code">📁 src<br/>📄 package.json<br/>⚙️ .github/workflows<br/>📝 README.md<br/>📄 LICENSE</div></div><aside class="mock-panel"><div class="ext-brand">${logo}<span>TrustPull</span></div><div class="mock-repo-label">SAMPLE REPORT · velora/fast-file-converter</div><div class="mock-risk-box"><strong>Review before running</strong><span>Two signals need a closer look. This is a sample, not a real scan.</span></div><div class="mock-result-line"><i>●</i><span>Install script makes an external request</span></div><div class="mock-result-line"><i>●</i><span>Workflow permissions could be narrowed</span></div><div class="mock-result-line"><i>✓</i><span>No known exposed secrets in sample</span></div><button class="button button-light mock-run" data-action="show-real-demo">Open full report →</button></aside></div></div></div><section class="content-card" style="margin-top:26px;padding:20px"><div class="card-head"><h3>What the panel will show</h3><span class="chip">Design preview</span></div><div class="feature-grid"><article class="feature-card"><div class="feature-icon">◎</div><h3>Repository context</h3><p>Confirm which repository and commit the report refers to.</p></article><article class="feature-card"><div class="feature-icon">⌕</div><h3>Top risk signals</h3><p>See the most relevant findings and jump to the full evidence view.</p></article><article class="feature-card"><div class="feature-icon">⌁</div><h3>Project fit</h3><p>Compare the candidate repo with the goal and stack you provide.</p></article></div></section></div>`;
}

function pricingView() {
 return `<div class="page-wrap"><div class="section-heading"><div class="eyebrow">EARLY ACCESS</div><h1 class="page-title">Clear pricing. No surprise charges.</h1><p class="page-subtitle">TrustPull is in preview. Public repository scans are currently available without an account. We are not collecting payments or offering paid plans yet.</p></div><div class="pricing-grid"><article class="content-card price-card featured"><span class="popular">AVAILABLE NOW</span><h3 class="price-name">Early access</h3><p class="price-desc">Try the current TrustPull preview</p><div class="price-amount">Free <small>during preview</small></div><p class="price-trial">No card and no account required for public repository scans.</p><button class="button button-dark" data-route="home">Scan a public repository <span>→</span></button><ul class="price-list"><li>Public GitHub repository review</li><li>Evidence and scan coverage details</li><li>ZIP review within current upload limits</li><li>Reports stay in this browser</li></ul></article><article class="content-card price-card"><span class="popular">PLANNED · NOT AVAILABLE</span><h3 class="price-name">Pro</h3><p class="price-desc">Paid access is not ready to purchase</p><div class="price-amount">Coming soon</div><p class="price-trial">No subscription, trial, or payment will be started from this page.</p><button class="button button-outline" type="button" disabled aria-disabled="true">Not available yet</button><ul class="price-list"><li>Pricing not set</li><li>Account entitlements not implemented</li><li>Billing provider not connected</li></ul></article><article class="content-card price-card"><span class="popular">PLANNED · NOT AVAILABLE</span><h3 class="price-name">Team</h3><p class="price-desc">Team workspaces are not ready</p><div class="price-amount">Coming soon</div><p class="price-trial">No team data or payment details are being collected.</p><button class="button button-outline" type="button" disabled aria-disabled="true">Not available yet</button><ul class="price-list"><li>Team accounts not implemented</li><li>Shared billing not implemented</li><li>Contact form not connected</li></ul></article></div><p class="pricing-foot">Preview access can change as the service develops. TrustPull does not currently charge users.</p></div>`;
}
function privacyView() {
 return `<div class="page-wrap"><div class="page-header-row"><div><div class="page-kicker">TRUSTPULL PREVIEW</div><h1 class="page-title">Data handling & security</h1><p class="page-subtitle">A plain-language summary of what the current preview processes. This is not a substitute for a reviewed legal privacy notice.</p></div></div><div class="content-card privacy-content" style="padding:24px"><h2>What a scan sends</h2><p class="finding-desc">A public GitHub scan sends the repository URL and any project goal or selected languages you enter to TrustPull's API. The scanner reads a bounded set of public text files at the repository commit it reports. It does not execute repository code.</p><p class="finding-desc">When you upload a ZIP, its contents are sent to the TrustPull API and inspected in memory. Do not upload private source, credentials, or sensitive data. The preview does not intentionally save ZIP archives.</p><h2>Where information goes</h2><ul class="price-list"><li>GitHub receives public repository metadata and file requests.</li><li>Supported dependency versions are checked with OSV; available project supply-chain signals may be fetched from OpenSSF Scorecard.</li><li>If you explicitly request AI suggestions and the feature is configured, your bounded goal/question and repository metadata are sent to the configured OpenAI model. Repository source files are not sent for those suggestions.</li><li>If sign-in is configured, the browser uses Supabase Auth. Passwords and SMS codes are submitted to Supabase; TrustPull does not store them. Supabase session tokens are kept in this browser’s local storage to keep the user signed in. The optional Supabase JavaScript SDK is loaded from esm.sh when sign-in is enabled.</li><li>The site loads web fonts from Google Fonts. The hosting platform and service providers may process ordinary connection and diagnostic data under their own terms.</li></ul><h2>Storage and deletion</h2><p class="finding-desc">Scan history is saved in local storage in the browser that performed the scan, up to 30 reports; it does not sync to another device. Use the button below to remove saved reports without signing out; clearing this site's browser storage also removes them. The API stores a short-lived hash derived from the request IP for rate limiting in Upstash; the configured entry expires after about 75 seconds. TrustPull does not currently offer a cross-device account history or billing account.</p><h2>Security limits</h2><p class="finding-desc">The scanner is an early-access static review aid. It can miss risks or flag harmless code. It does not inspect all binaries, run a malware sandbox, or guarantee safety. See <a href="https://github.com/Tarundeep1357/trustpull/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">how to report a security issue</a>. Before collecting accounts broadly or launching commercially, the owner must publish a legally reviewed privacy notice and terms that match the final hosting and retention setup.</p><button class="button button-outline" data-action="clear-scan-history">Clear saved scan history</button> <button class="button button-outline" data-route="home">Back to scanner</button></div></div>`;
}

function reportView() {
 return `<div class="page-wrap"><div class="report-top"><div><div class="page-kicker">REPORT PREVIEW</div><h1 class="page-title">See what a real scan reports.</h1><p class="report-id">The homepage sample is a stored scan of the TrustPull repository itself. It is not a live result; open the GitHub link or run a fresh scan for current findings.</p></div></div><div class="content-card" style="padding:24px"><p class="finding-desc">No repository has been scanned in this browser session yet. Open the TrustPull sample report to inspect findings, or return to the home page and run a live scan.</p><button class="button button-dark" data-action="show-real-demo">Open real scan snapshot →</button><button class="button button-outline" data-route="home">Scan a repository</button></div></div>`;
}

const routes = {home:homeView,dashboard:dashboardView,extension:extensionView,pricing:pricingView,privacy:privacyView,report:()=>liveReport?buildReportView(liveReport,reportSnapshot):reportView()};
function render(route = 'home') {
  currentRoute = routes[route] ? route : 'home';
  page.classList.remove('page-enter');
  page.removeEventListener('animationend', finishRouteAnimation);
  page.innerHTML = routes[currentRoute]();
  void page.offsetWidth;
  page.classList.add('page-enter');
  page.addEventListener('animationend', finishRouteAnimation);
  if (currentRoute === 'home') {
    const note=document.querySelector('.scan-meta');if(note)note.textContent='Live check · GitHub, OSV, Scorecard · ZIP sent to TrustPull in memory; code is never run';
    loadHomepageSnapshots();
  }
  if (currentRoute === 'dashboard') renderSavedHistory();
  document.querySelectorAll('[data-route]').forEach(el=>el.classList.toggle('active-nav',el.dataset.route===currentRoute));
  page.focus({preventScroll:true});
  window.scrollTo({top:0,behavior:'smooth'});
}
function finishRouteAnimation(event) {
  if (event.target !== page || event.animationName !== 'routeEnter') return;
  page.classList.remove('page-enter');
  page.removeEventListener('animationend', finishRouteAnimation);
}
function openModal() {window.trustPullAuth?.resetView();modal.classList.add('open');modal.setAttribute('aria-hidden','false');setTimeout(()=>document.querySelector('#auth-email')?.focus(),50)}
function closeModal() {window.trustPullAuth?.resetView();modal.classList.remove('open');modal.setAttribute('aria-hidden','true')}
async function sampleScan(source, goal='', stack='', slotId='scan-progress-slot', formId='scan-form') {
  scanSource = source;activeZipFile=null;
  const slot = document.getElementById(slotId);
  if (!slot) return;
  slot.innerHTML = `<div class="scan-progress"><i class="spinner"></i><span>Inspecting public repository metadata and selected text files…</span></div>`;
  const submit=document.querySelector(`#${formId} button[type="submit"]`);if(submit){submit.disabled=true;submit.setAttribute('aria-busy','true')}
  try {
    const response=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:source,goal,stack})});
    const data=await response.json();
    if(!response.ok)throw new Error([data.error||'Scan failed. Try again.',data.incident_id?`Reference: ${data.incident_id}`:''].filter(Boolean).join(' · '));
    liveReport=data;reportSnapshot=false;saveReport(data);render('report');
  } catch(error) {
    slot.innerHTML=`<div class="auth-status error">${escapeHTML(error.message||'Could not scan repository. Ensure the TrustPull server is running.')}</div>`;
    if(submit){submit.disabled=false;submit.removeAttribute('aria-busy')}
  }
}

function selectedStacks(container='#report-stack-options') {
  return [...document.querySelectorAll(`${container} input:checked`)].map(input=>input.value);
}

function updateStackPicker(picker) {
  const selected=[...picker.querySelectorAll('.stack-picker-menu input[type=checkbox]:checked')];
  const label=picker.querySelector('.stack-picker-toggle span');
  if(label)label.textContent=selected.length?`${selected.length} language${selected.length===1?'':'s'} selected`:'Choose languages';
}

async function scanZip(file,goal='',stack=[],slotId='scan-progress-slot') {
  activeZipFile=file;
  const slot=document.getElementById(slotId);
  if(slot)slot.innerHTML=`<div class="scan-progress"><i class="spinner"></i><span>Inspecting selected ZIP in memory… archive files are never executed.</span></div>`;
  const form=new FormData();form.append('file',file);form.append('goal',goal);form.append('stack',Array.isArray(stack)?stack.join(', '):stack);
  try {
    const response=await fetch('/api/scan-zip',{method:'POST',body:form});const data=await response.json();
    if(!response.ok)throw new Error([data.error||'ZIP review failed.',data.incident_id?`Reference: ${data.incident_id}`:''].filter(Boolean).join(' · '));
    liveReport=data;reportSnapshot=false;saveReport(data);render('report');
  } catch(error) { if(slot)slot.innerHTML=`<div class="auth-status error">${escapeHTML(error.message||'Could not inspect this ZIP.')}</div>`; }
}

async function generateProjectAdvice(button, context={}) {
  const slot=document.querySelector('#project-advice-result')||document.querySelector('#ai-advice-result');
  const fit=liveReport?.fit||{};
  const goal=String(context.goal??fit.goal??'').trim();
  const stack=Array.isArray(context.stack)?context.stack:(Array.isArray(fit.stack_match)?fit.stack_match.map(item=>item.stack):[]);
  const question=String(context.message??goal).trim()||(stack.length?`My project uses ${stack.join(', ')}. Suggest how this repository could fit, and what I should verify.`:'');
  if(!slot||!liveReport)return;
  if(!question){slot.textContent='Add your project goal or select a language above so the model has context.';return;}
  button.disabled=true;button.setAttribute('aria-busy','true');slot.innerHTML='<div class="scan-progress"><i class="spinner"></i><span>Asking the configured AI model for project-specific guidance…</span></div>';
  try {
    const response=await fetch('/api/project-advice',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({goal,message:question,stack,repository:{full_name:liveReport.repository?.full_name,description:liveReport.repository?.description,language:liveReport.repository?.language},fit:{matching_terms:fit.matching_terms,stack_match:fit.stack_match,maintenance:fit.maintenance,recommendations:fit.recommendations}})});
    const data=await response.json();if(!response.ok)throw new Error(data.error||'AI advice is unavailable.');
    slot.innerHTML=`<article class="ai-advice-copy">${escapeHTML(data.advice).replace(/\n/g,'<br>')}</article><small>Generated for this request by ${escapeHTML(data.provider||'the configured model')}. Review the cited repository evidence yourself.</small>`;
  } catch(error) {slot.innerHTML=`<div class="ai-advice-unavailable">${escapeHTML(error.message||'AI advice is unavailable.')} This does not affect the security scan.</div>`;}
  finally {button.disabled=false;button.removeAttribute('aria-busy')}
}

async function showDemoReport(sampleKey=activeSampleKey) {
  activeZipFile=null;
  try {
    const response=await fetch(SAMPLE_REPORT_PATHS[sampleKey in SAMPLE_REPORT_PATHS?sampleKey:'yes'],{cache:'force-cache'});
    if(!response.ok)throw new Error('The saved scan snapshot could not be loaded.');
    liveReport=await response.json();reportSnapshot=true;render('report');
  } catch(error) { showToast(error.message||'Could not open the real scan snapshot.'); }
}

function renderSavedHistory() {
 const root=document.querySelector('.dash-main');if(!root)return;
 const history=getHistory();
 const content=history.length?history.map(report=>`<div class="repo-scan-row"><span class="repo-glyph">⌘</span><div class="repo-row-copy"><strong>${escapeHTML(report.repository?.full_name)}</strong><small>${new Date(report.scanned_at).toLocaleString()} · ${report.files_inspected||0} files inspected</small></div><span class="status-pill">${escapeHTML(report.verdict)}</span><button class="tiny-link" data-open-saved="${escapeHTML(report.repository?.full_name)}">Open →</button></div>`).join(''):`<div class="saved-scan-empty">Your scans will appear here after you analyze a public repository. Reports are saved only in this browser.</div>`;
 root.innerHTML=`<div class="card-head"><h3>Your repository reviews</h3><button class="tiny-link" data-route="home">＋ New scan</button></div>${content}`;
}

let activeFindingFilter = 'all';
function updateFindingFilters() {
  const cards=[...document.querySelectorAll('[data-finding-card]')];
  if(!cards.length)return;
  const query=(document.querySelector('#findings-search')?.value||'').trim().toLowerCase();
  let visible=0;
  cards.forEach(card=>{const matchesSeverity=activeFindingFilter==='all'||card.dataset.severity===activeFindingFilter;const matchesQuery=!query||card.dataset.search.includes(query);card.hidden=!(matchesSeverity&&matchesQuery);if(!card.hidden)visible++});
  const count=document.querySelector('#findings-result-count');if(count)count.textContent=`Showing ${visible} of ${cards.length} findings`;
  const empty=document.querySelector('#findings-empty-state');if(empty)empty.hidden=visible!==0;
}
document.addEventListener('input',(event)=>{if(event.target.id==='findings-search')updateFindingFilters();if(event.target.matches('.stack-search')){const q=event.target.value.trim().toLowerCase();document.querySelectorAll('.stack-option').forEach(item=>{item.hidden=!item.textContent.toLowerCase().includes(q)})}});
document.addEventListener('click',(event)=>{const filter=event.target.closest('[data-finding-filter]');if(!filter)return;activeFindingFilter=filter.dataset.findingFilter;document.querySelectorAll('[data-finding-filter]').forEach(button=>{const selected=button===filter;button.classList.toggle('active',selected);button.setAttribute('aria-pressed',String(selected))});updateFindingFilters()});

document.addEventListener('click', (event)=>{
  const openSample=event.target.closest('[data-open-sample]');
  if(openSample){activeSampleKey=openSample.dataset.openSample;showDemoReport(activeSampleKey);return}
  const stackToggle=event.target.closest('[data-stack-toggle]');
  if(stackToggle){const picker=stackToggle.closest('.stack-picker');const menu=picker?.querySelector('.stack-picker-menu');const open=menu?.hidden??true;if(menu)menu.hidden=!open;stackToggle.setAttribute('aria-expanded',String(open));return}
  if(!event.target.closest('.stack-picker'))document.querySelectorAll('.stack-picker').forEach(picker=>{const menu=picker.querySelector('.stack-picker-menu');const toggle=picker.querySelector('[data-stack-toggle]');if(menu)menu.hidden=true;if(toggle)toggle.setAttribute('aria-expanded','false')})
  const saved=event.target.closest('[data-open-saved]');
  if(saved){const found=getHistory().find(item=>item.repository?.full_name===saved.dataset.openSaved);if(found){activeZipFile=null;liveReport=found;reportSnapshot=false;render('report')}return}
  const nav=event.target.closest('[data-route]');
  if(nav){event.preventDefault();render(nav.dataset.route);document.querySelector('.main-nav').classList.remove('open');document.querySelector('.menu-toggle').setAttribute('aria-expanded','false');return}
  const scroll=event.target.closest('[data-scroll]');
  if(scroll){event.preventDefault();render('home');setTimeout(()=>document.getElementById(scroll.dataset.scroll)?.scrollIntoView({behavior:'smooth'}),50);return}
  const action=event.target.closest('[data-action]');
  if(!action)return;
  event.preventDefault();
  switch(action.dataset.action){
    case 'show-report':case 'show-real-demo':showDemoReport();break;
    case 'connect-github':showToast('GitHub OAuth is optional and not configured. Paste a public repository URL to scan without granting GitHub permissions.');break;
    case 'sign-in':openModal();break;
    case 'sign-out':window.trustPullAuth?.signOut();break;
    case 'create-account':openModal();window.trustPullAuth?.setMode('signup');break;
    case 'close-modal':closeModal();break;
    case 'clear-scan-history':if(window.confirm('Clear all TrustPull scan reports saved in this browser? This cannot be undone.')){localStorage.removeItem(HISTORY_KEY);localStorage.removeItem(LEGACY_HISTORY_KEY);showToast('Saved scan history cleared from this browser.')}break;
    case 'fake-signup':openModal();break;
    case 'generate-project-advice':generateProjectAdvice(action);break;
    case 'download-report':downloadReport();break;
    case 'print-report':window.print();break;
  }
});

document.addEventListener('submit',(event)=>{
  if(event.target.id==='report-context-form'){
    event.preventDefault();
    const goal=document.querySelector('#report-project-goal')?.value.trim()||'';
    const stack=selectedStacks('#report-stack-options');
    const button=event.target.querySelector('button[type="submit"]');
    generateProjectAdvice(button,{goal,stack});
    return;
  }
  if(event.target.id==='scan-form'){
    event.preventDefault();
    const input=document.querySelector('#repo-url');
    const value=input.value.trim();
    if(!/^https:\/\/(www\.)?github\.com\/[\w.-]+\/[\w.-]+\/?$/.test(value)){input.setCustomValidity('Enter a public github.com/owner/repository URL.');input.reportValidity();input.setCustomValidity('');return}
    sampleScan(value,'',[]);
  }
});

document.addEventListener('change',(event)=>{
  if(event.target.matches('.stack-picker-menu input[type="checkbox"]'))updateStackPicker(event.target.closest('.stack-picker'));
  if(event.target.id==='zip-input'&&event.target.files?.[0]){
    const name=event.target.files[0].name;
    const file=event.target.files[0];
    if(!name.toLowerCase().endsWith('.zip')){showToast('Choose a .zip archive.');return}
    const isLocal=['localhost','127.0.0.1'].includes(location.hostname);const zipLimitMb=isLocal?8:4;if(file.size>zipLimitMb*1024*1024){showToast(`ZIP uploads are limited to ${zipLimitMb} MB in this preview.`);return}
    const label=document.querySelector('#upload-name');if(label)label.textContent=`Selected: ${name}`;
    scanZip(file);
  }
});

document.addEventListener('click',(event)=>{
  if(event.target.closest('#zip-upload-open'))document.querySelector('#zip-input')?.click();
});

document.querySelector('.menu-toggle').addEventListener('click',(event)=>{
  const nav=document.querySelector('.main-nav');const open=nav.classList.toggle('open');event.currentTarget.setAttribute('aria-expanded',String(open));
});
modal.addEventListener('click',(event)=>{if(event.target===modal)closeModal()});
document.addEventListener('keydown',(event)=>{if(event.key==='Escape')closeModal()});
function navigateHash(){const route=location.hash.replace('#','');if(route==='report'&&!liveReport){showDemoReport();return}if(routes[route])render(route)}
window.addEventListener('hashchange',navigateHash);
if(location.hash.replace('#','')==='report'&&!liveReport)showDemoReport();else render(location.hash.replace('#','')||'home');
