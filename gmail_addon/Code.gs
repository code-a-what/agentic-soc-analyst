/**
 * Agentic SOC Analyst - Gmail add-on.
 * 1) Open any email -> sidebar shows the verdict from your backend.
 * 2) autoScan() labels new inbox mail SOC/Safe, SOC/Caution, SOC/Phishing (near real time).
 *    High-risk mail is also moved out of the inbox into SOC/Phishing (never deleted) and can be
 *    restored with one click.
 * 3) sendDigest() emails you a summary every morning; the home card shows live stats.
 * Run setup() once after editing BACKEND_URL / API_KEY below (leave them as-is if you already ran setup:
 * the values are remembered, and setup() will not overwrite them with the placeholders).
 */
var BACKEND_URL = 'https://YOUR-PUBLIC-URL';   // no trailing slash, must be https
var API_KEY = 'same-value-as-SOC_API_KEY';

var AUTO_MOVE = true;      // move high-risk mail out of the inbox (into the SOC/Phishing label)
var DIGEST_HOUR = 8;       // daily digest time, 24h clock, in the script's time zone

var LOOK = {
  allow:      { icon: '✅', label: 'Looks safe',          color: '#188038', gmail: 'SOC/Safe' },
  warn_user:  { icon: '⚠️', label: 'Be careful',          color: '#b06000', gmail: 'SOC/Caution' },
  quarantine: { icon: '🛑', label: 'Likely phishing',     color: '#d93025', gmail: 'SOC/Phishing' }
};

function setup() {
  var p = {};
  if (BACKEND_URL.indexOf('YOUR-PUBLIC-URL') < 0) p.BACKEND_URL = BACKEND_URL;
  if (API_KEY.indexOf('same-value') < 0) p.API_KEY = API_KEY;
  if (Object.keys(p).length) PropertiesService.getScriptProperties().setProperties(p);
  installTrigger();
}
function cfg(k) { return PropertiesService.getScriptProperties().getProperty(k) || (k === 'API_KEY' ? API_KEY : BACKEND_URL); }

function call(path, payload) {
  var res = UrlFetchApp.fetch(cfg('BACKEND_URL') + path, {
    method: 'post', contentType: 'application/json', muteHttpExceptions: true,
    headers: { 'X-API-Key': cfg('API_KEY') }, payload: JSON.stringify(payload)
  });
  if (res.getResponseCode() !== 200) throw new Error('Backend ' + res.getResponseCode() + ': ' + res.getContentText().slice(0, 200));
  return JSON.parse(res.getContentText());
}

function analyzeMessage(msg) {
  var raw = msg.getRawContent();
  if (raw.length > 150000) raw = raw.slice(0, 150000);
  return call('/analyze', { channel: 'email', raw: raw, ext_id: msg.getId() });
}

// ---------- sidebar ----------
function onHomepage() {
  var card = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('SOC Analyst').setSubtitle('Agentic phishing protection'));
  var stats = CardService.newCardSection().setHeader('Your protection at a glance');
  try {
    var s = call('/stats', { hours: 24 });
    var agree = s.feedback.agreement === null ? 'n/a' : Math.round(s.feedback.agreement * 100) + '%';
    stats.addWidget(CardService.newDecoratedText().setTopLabel('Scanned (last 24h)').setText('<b>' + s.period.scanned + '</b>'))
      .addWidget(CardService.newDecoratedText().setTopLabel('Flagged / moved to SOC/Phishing')
        .setText('<b>' + s.period.flagged + '</b> / <b>' + s.period.moved + '</b>'))
      .addWidget(CardService.newDecoratedText().setTopLabel('All time: scanned · flagged · high risk')
        .setText(s.total + ' · ' + s.flagged + ' · ' + s.high))
      .addWidget(CardService.newDecoratedText().setTopLabel('Your feedback labels · agent agreed')
        .setText('<b>' + s.feedback.n + '</b> · ' + agree))
      .addWidget(CardService.newDecoratedText().setTopLabel('Trusted senders (marked safe twice)')
        .setText('<b>' + s.trusted.length + '</b>' + (s.trusted.length ? '  ' + esc(s.trusted.slice(0, 3).join(', ')) : '')));
    if (s.top_domains.length) {
      stats.addWidget(CardService.newTextParagraph().setText('<b>Recurring flagged domains:</b> ' +
        s.top_domains.map(function (d) { return esc(d.domain) + ' (' + d.count + ')'; }).join(', ')));
    }
  } catch (err) {
    stats.addWidget(CardService.newTextParagraph().setText('Could not load stats.<br><i>' + esc(String(err.message).slice(0, 160)) + '</i>'));
  }
  card.addSection(stats);
  card.addSection(CardService.newCardSection().setHeader('Actions')
    .addWidget(CardService.newTextButton().setText('Scan my latest inbox mail')
      .setOnClickAction(CardService.newAction().setFunctionName('scanNow')))
    .addWidget(CardService.newTextButton().setText('Email me the digest now')
      .setOnClickAction(CardService.newAction().setFunctionName('digestNow')))
    .addWidget(CardService.newTextButton().setText('Learn from my feedback (retune)')
      .setOnClickAction(CardService.newAction().setFunctionName('retuneNow'))));
  return card.build();
}

function notify(text) {
  return CardService.newActionResponseBuilder().setNotification(CardService.newNotification().setText(text)).build();
}

function retuneNow() {
  var r = call('/retune', {});
  return notify(r.ok ? 'Retuned on ' + r.n + ' labels: accuracy ' + Math.round(r.accuracy_before * 100) + '% → ' +
    Math.round(r.accuracy_after * 100) + '%.' : 'Not yet: ' + r.reason);
}

function digestNow() { sendDigest(); return notify('Digest sent to your inbox.'); }

function scanNow() {
  var n = autoScan();
  return notify('Scanned ' + n + ' message(s).');
}

function onMessage(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  try {
    var msg = GmailApp.getMessageById(e.gmail.messageId);
    return buildCard(analyzeMessage(msg), e.gmail.messageId);
  } catch (err) {
    return CardService.newCardBuilder()
      .setHeader(CardService.newCardHeader().setTitle('SOC Analyst'))
      .addSection(CardService.newCardSection().addWidget(CardService.newTextParagraph()
        .setText('Could not reach the analysis backend.<br><i>' + String(err.message).slice(0, 200) + '</i>')))
      .build();
  }
}

function buildCard(r, messageId) {
  var a = r.response.recommended_action, look = LOOK[a], t = r.triage, inv = r.investigation;
  var pct = Math.round(t.risk_score * 100);
  var bar = '█'.repeat(Math.round(pct / 10)) + '░'.repeat(10 - Math.round(pct / 10));

  var verdict = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(
      '<font color="' + look.color + '"><b>' + look.icon + ' ' + look.label + '</b></font>'))
    .addWidget(CardService.newDecoratedText().setTopLabel('Risk score').setText('<b>' + pct + '%</b>  ' + bar)
      .setBottomLabel('triage level: ' + t.risk_level))
    .addWidget(CardService.newTextParagraph().setText(esc(r.response.explanation)));

  var why = CardService.newCardSection().setHeader('Why').setCollapsible(true).setNumUncollapsibleWidgets(3);
  t.top_reasons.slice(0, 6).forEach(function (x) {
    var neg = x.weight < 0;
    why.addWidget(CardService.newDecoratedText()
      .setText('<font color="' + (neg ? '#188038' : '#d93025') + '">' + (neg ? '▼ ' : '▲ ') + '</font>' + esc(x.text))
      .setBottomLabel((x.weight > 0 ? '+' : '') + x.weight));
  });
  if (!t.top_reasons.length) why.addWidget(CardService.newTextParagraph().setText('No risk indicators found.'));

  var card = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('SOC Analyst').setSubtitle('Triage → Investigation → Response'))
    .addSection(verdict).addSection(why);

  if (inv) {
    var s = CardService.newCardSection().setHeader('Investigation').setCollapsible(true).setNumUncollapsibleWidgets(1);
    s.addWidget(CardService.newDecoratedText().setTopLabel('Related entities (BFS, depth 2)')
      .setText('<b>' + inv.blast_radius + '</b>' + (inv.campaign_suspected ? '  · campaign suspected' : '')));
    if (inv.chain.length) s.addWidget(CardService.newTextParagraph().setText('<b>Chain:</b> ' + inv.chain.map(esc).join(' → ')));
    inv.similar_incidents.slice(0, 2).forEach(function (x) {
      s.addWidget(CardService.newTextParagraph().setText('≈' + x.similarity + ' ' + esc(x.source) + ': “' + esc(x.text.slice(0, 90)) + '…”'));
    });
    card.addSection(s);
  }

  if (AUTO_MOVE && a === 'quarantine') {
    card.addSection(CardService.newCardSection().setHeader('Review folder')
      .addWidget(CardService.newTextParagraph().setText(
        'High-risk mail is moved out of your inbox into the <b>SOC/Phishing</b> label. Nothing is deleted.'))
      .addWidget(fbButton('Not phishing - restore to inbox', r.id, 'safe', messageId)));
  }

  card.addSection(CardService.newCardSection().setHeader('Was this right?').addWidget(
    CardService.newButtonSet()
      .addButton(fbButton('It’s phishing', r.id, 'phish', messageId))
      .addButton(fbButton('It’s safe', r.id, 'safe', messageId))));
  return card.build();
}

function fbButton(text, id, verdict, messageId) {
  return CardService.newTextButton().setText(text).setOnClickAction(
    CardService.newAction().setFunctionName('onFeedback')
      .setParameters({ id: String(id), verdict: verdict, messageId: String(messageId || '') }));
}

function onFeedback(e) {
  var res = call('/feedback', { id: parseInt(e.parameters.id, 10), verdict: e.parameters.verdict });
  var mid = e.parameters.messageId, note = 'Thanks - feedback saved. The agent will learn from it.';
  try {
    if (mid && e.parameters.verdict === 'safe') {
      restoreThread(mid);
      note = 'Restored to your inbox and marked safe.';
      if (res.trusted_domain) note += ' ' + res.trusted_domain + ' is now a trusted sender.';
    } else if (mid && e.parameters.verdict === 'phish' && AUTO_MOVE) {
      moveToReview(mid);
      note = 'Marked as phishing and moved to SOC/Phishing.';
    }
  } catch (err) { console.error(err); }
  return notify(note);
}

// Move to / restore from the review folder (a Gmail label). Nothing is ever deleted.
function restoreThread(messageId) {
  GmailApp.getMessageById(messageId).getThread().moveToInbox()
    .removeLabel(label('SOC/Phishing')).removeLabel(label('SOC/Caution')).addLabel(label('SOC/Safe'));
}
function moveToReview(messageId) {
  GmailApp.getMessageById(messageId).getThread().addLabel(label('SOC/Phishing'))
    .removeLabel(label('SOC/Safe')).moveToArchive();
}

function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

// ---------- near-real-time auto scan + labelling ----------
function label(name) { return GmailApp.getUserLabelByName(name) || GmailApp.createLabel(name); }

function autoScan() {
  var scanned = label('SOC/Scanned'), n = 0;
  var threads = GmailApp.search('in:inbox newer_than:2d -label:SOC/Scanned', 0, 15);
  threads.forEach(function (th) {
    var msgs = th.getMessages(), msg = msgs[msgs.length - 1];
    try {
      var r = analyzeMessage(msg);
      var act = r.response.recommended_action;
      th.addLabel(label(LOOK[act].gmail)).addLabel(scanned);
      if (AUTO_MOVE && act === 'quarantine') th.moveToArchive();   // out of the inbox, kept under SOC/Phishing
      n++;
    } catch (err) { console.error(err); }
  });
  return n;
}

// ---------- daily digest ----------
function sendDigest() {
  var d = call('/digest', { hours: 24 });
  MailApp.sendEmail(Session.getEffectiveUser().getEmail(), d.subject, d.text, { htmlBody: d.html, name: 'SOC Analyst' });
}

function installTrigger() {
  ScriptApp.getProjectTriggers().forEach(function (t) {
    var h = t.getHandlerFunction();
    if (h === 'autoScan' || h === 'sendDigest') ScriptApp.deleteTrigger(t);
  });
  ScriptApp.newTrigger('autoScan').timeBased().everyMinutes(1).create();
  ScriptApp.newTrigger('sendDigest').timeBased().atHour(DIGEST_HOUR).everyDays(1).create();
}
