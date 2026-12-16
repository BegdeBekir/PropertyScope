package io.github.begdebekir.burp.propertyscope;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * PropertyScope — object-property-level authorization testing (OWASP API3:2023), learned from the application's own
 * JSON objects and its own client code, with mass assignment proven by reading the object back.
 *
 * <p><b>Learning.</b> An {@link HttpHandler} only decides, from the tool source, scope, method and MIME type, whether a
 * Proxy response is worth learning from and queues it to a worker; it never parses bodies itself. The worker builds
 * endpoint templates from JSON responses (which properties each returns, with types and samples) and an index of the
 * property names the application's own JavaScript / HTML templates reference. The same learning also runs inside the
 * passive scan check, so it works whether the traffic reaches the extension through the Proxy listener (Burp
 * Community) or through Burp's passive scanner (Professional).</p>
 *
 * <p><b>Excessive data exposure</b> is decided in a {@link PassiveScanCheck}: a property a JSON response returns that no
 * observed client code uses, and whose name is sensitive, is returned as a scanner issue — but only once client code
 * has actually been observed, so an incomplete capture does not produce false positives. The results table lists the
 * same findings for Community users. No request is ever sent for this.</p>
 *
 * <p><b>Mass assignment</b> pairs a write with the read model of the same object, injects type-appropriate changed
 * values for privilege / ownership / financial properties the client never sends (taken from the object itself, not
 * from a word list), isolates each by bisection, and <b>reads the object back with the same session</b>. Only a value
 * that actually persisted is a finding; a value echoed in the write response but not stored is "echoed only". Original
 * values are restored afterwards. Because this changes the tester's own account (role, ownership, balance), it runs
 * by default only on an explicit context-menu action. An {@link ActiveScanCheck} shares the same engine but is off by
 * default: it runs only when the user opts in, only on PUT / PATCH requests with a JSON object body, only while
 * "restore original values" is on, and with a bounded number of candidate properties, so a scan finishes in bounded
 * time and never leaves the object changed. Confirmed findings from the manual action are added to the site map
 * (a manual test is not a scanner task); failures to do so are logged.</p>
 */
public class PropertyScopeExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "PropertyScope – Mass Assignment & Excessive Data Exposure Tester";
    static final String TAB = "PropertyScope";

    static final String BG_EXPOSURE = "APIs that serialise a whole internal object into the response often return more "
            + "than the client needs. Properties the UI never uses — password hashes, tokens, internal flags, other "
            + "users' personal data — are still visible to anyone who reads the raw HTTP response. This is OWASP "
            + "API3:2023 (Broken Object Property Level Authorization / excessive data exposure).";
    static final String BG_MASS = "When a server binds a request body straight onto its model, a client can set "
            + "properties it was never offered in the UI — role, isAdmin, ownerId, balance — and change its own "
            + "privileges, ownership or balance. This is the writable side of OWASP API3:2023 (mass assignment).";

    // Bounds for everything learned during a session (large projects).
    static final int MAX_ENDPOINTS = 2_000;
    static final int MAX_PROPS_PER_ENDPOINT = 400;
    static final int MAX_USAGE_NAMES = 50_000;
    static final int MAX_STATUS = 20_000;
    static final int MAX_PENDING = 500;
    /** Candidate cap for the active scan check, so an unattended scan finishes in bounded time. */
    static final int MAX_SCAN_CANDIDATES = 16;

    private static final Pattern NAME_OK = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$.\\-]*");

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Workers, the HTTP
     * handler and the scan checks receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(boolean learn, boolean scopeOnly, boolean reportIssues, boolean restore, String readBack,
                    String custom, int delayMs, boolean scanMass) {
        static final Settings DEFAULTS = new Settings(true, true, true, true, "", "", 0, false);

        /** Valid extra candidate names, lower-cased and normalised; invalid entries are skipped (see {@link #problems}). */
        Set<String> customSet() {
            Set<String> out = new LinkedHashSet<>();
            for (String s : splitNames(custom)) if (NAME_OK.matcher(s).matches()) {
                out.add(s.toLowerCase(Locale.ROOT));
                out.add(Sensitivity.norm(s));
            }
            return out;
        }

        boolean readBackValid() { return readBackProblem(readBack) == null; }

        /** Human-readable problems with the settings, empty when everything is valid. */
        List<String> problems() {
            List<String> out = new ArrayList<>();
            String rb = readBackProblem(readBack);
            if (rb != null) out.add(rb);
            List<String> bad = invalidNames(custom);
            if (!bad.isEmpty()) out.add("Invalid extra candidate name(s), skipped: " + String.join(", ", bad));
            return out;
        }
    }

    /** Null if the read-back override is blank, an absolute path, or a full http(s) URL with a host; else the problem. */
    static String readBackProblem(String v) {
        if (v == null || v.isBlank()) return null;
        String t = v.trim();
        if (t.contains(" ")) return "Read-back URL / path must not contain spaces; mass-assignment tests are reported "
                + "as UNVERIFIABLE until it is fixed.";
        String lower = t.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            String rest = t.substring(t.indexOf("://") + 3);
            if (rest.isEmpty() || rest.startsWith("/")) return "Read-back URL has no host; mass-assignment tests are "
                    + "reported as UNVERIFIABLE until it is fixed.";
            return null;
        }
        if (t.startsWith("/")) return null;
        return "Read-back must be an absolute path (/api/items/1) or a full http(s) URL; mass-assignment tests are "
                + "reported as UNVERIFIABLE until it is fixed.";
    }

    static List<String> splitNames(String custom) {
        List<String> out = new ArrayList<>();
        if (custom == null) return out;
        for (String s : custom.split(",")) if (!s.isBlank()) out.add(s.trim());
        return out;
    }

    /** Extra candidate names that are not property identifiers (they would never match a JSON property). */
    static List<String> invalidNames(String custom) {
        List<String> bad = new ArrayList<>();
        for (String s : splitNames(custom)) if (!NAME_OK.matcher(s).matches()) bad.add(s);
        return bad;
    }

    /** Puts into a size-capped map; returns false (and stores nothing) when a new key would exceed the cap. */
    static <K, V> boolean putCapped(Map<K, V> map, K key, V value, int cap) {
        if (!map.containsKey(key) && map.size() >= cap) return false;
        map.put(key, value);
        return true;
    }

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; read by the handler, workers and scan checks. */
    private volatile Settings current = Settings.DEFAULTS;

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger tested = new AtomicInteger();
    private final AtomicInteger confirmedCount = new AtomicInteger();
    private final AtomicInteger errors = new AtomicInteger();
    private final AtomicInteger pending = new AtomicInteger();
    private final AtomicBoolean capWarned = new AtomicBoolean();
    private final AtomicBoolean queueWarned = new AtomicBoolean();

    // Learned model and usage index (shared across handler / worker / scanner threads; all bounded, cleared on unload).
    private final Map<String, Endpoint> endpoints = new ConcurrentHashMap<>();
    private final Set<String> usage = ConcurrentHashMap.newKeySet();
    private final Set<String> reportedExposure = ConcurrentHashMap.newKeySet();
    private final Set<String> deferredNote = ConcurrentHashMap.newKeySet();
    private final Map<String, String> writableStatus = new ConcurrentHashMap<>(); // template|path -> writable verdict
    private final AtomicBoolean clientCodeObserved = new AtomicBoolean(false);

    // UI (EDT only)
    private JCheckBox learnFromProxy;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JCheckBox restoreAfter;
    private JCheckBox scanMass;
    private JTextField readBackOverride;
    private JTextField customProps;
    private JSpinner delayMs;
    private JLabel stats;
    private JLabel problem;

    /** What was learned about one endpoint template. Evidence is a temp-file-backed copy, never the live message. */
    static final class Endpoint {
        final String template;
        volatile String url;
        final Map<String, ObjectModel.Prop> props = Collections.synchronizedMap(new LinkedHashMap<>());
        volatile HttpRequestResponse evidence;

        Endpoint(String template, String url) {
            this.template = template;
            this.url = url;
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "propertyscope", 4);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.extension().registerUnloadingHandler(() -> {
            ResultsTable t = table;
            if (t != null) t.saveNow();
            if (pool != null) pool.shutdownNow();
            endpoints.clear();
            usage.clear();
            reportedExposure.clear();
            deferredNote.clear();
            writableStatus.clear();
        });
        api.logging().logToOutput(NAME + " loaded — learns object models and client property usage from proxy traffic; "
                + "right-click a POST/PUT/PATCH request with a JSON body and choose \"PropertyScope: test mass assignment\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        learnFromProxy = new JCheckBox("Learn object models & client usage from traffic (Proxy and passive scanner)", Ui.prefBool(api, "ps.learn", true));
        scopeOnly = new JCheckBox("In-scope traffic only", Ui.prefBool(api, "ps.scope", true));
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "ps.issues", true));
        restoreAfter = new JCheckBox("Restore original values after a mass-assignment test", Ui.prefBool(api, "ps.restore", true));
        scanMass = new JCheckBox("Also run the mass-assignment test in active scans (PUT/PATCH only; changes your own "
                + "object, then restores it)", Ui.prefBool(api, "ps.scanmass", false));
        readBackOverride = new JTextField(Ui.pref(api, "ps.readback", ""), 36);
        readBackOverride.setToolTipText("Optional: the URL or absolute path PropertyScope should GET to read the object back. "
                + "Leave blank to derive it from the write (the same path).");
        customProps = new JTextField(Ui.pref(api, "ps.custom", ""), 36);
        customProps.setToolTipText("Optional: names of properties that appear in the object's read model and should also be "
                + "tested, comma-separated. PropertyScope never injects a name the object itself does not return.");
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ps.delay", "0"), 0), 0, 10000, 50));
        stats = new JLabel(statsText());
        problem = Ui.plainLabel(" ");
        problem.setForeground(new Color(0xC0, 0x30, 0x30));

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton matrix = Ui.button("Export property matrix…", e -> exportMatrix());

        Runnable refresh = () -> { current = settings(); showProblems(); };
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
        };
        readBackOverride.getDocument().addDocumentListener(dl);
        customProps.getDocument().addDocumentListener(dl);
        for (JCheckBox b : new JCheckBox[]{learnFromProxy, scopeOnly, reportIssues, restoreAfter, scanMass})
            b.addItemListener(e -> refresh.run());
        delayMs.addChangeListener(e -> refresh.run());
        current = settings();
        showProblems();

        JPanel left = Ui.stack(
                Ui.row(learnFromProxy),
                Ui.row(scopeOnly, reportIssues),
                Ui.row(restoreAfter),
                Ui.row(scanMass),
                Ui.field("Read-back URL / path (optional): ", readBackOverride),
                Ui.field("Extra candidate properties (from the read model): ", customProps),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.row(save, matrix, stats),
                problem);

        ResultsTable t = new ResultsTable(api,
                new String[]{"#", "Kind", "Endpoint", "Property", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
        t.persistIn("table");
        t.setReportTitle("PropertyScope — mass assignment & excessive data exposure");
        t.setColumnWidths(45, 110, 380, 160, 300);
        table = t;

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("PropertyScope — mass assignment proven by read-back, data exposure judged against the app's own client code",
                "Candidate properties come from the application's own objects, never from a word list. A mass-assignment "
                        + "finding needs the injected value to <b>persist when the object is read back with the same "
                        + "session</b>; a value that is only echoed in the write response is not a finding. A sensitive "
                        + "property is reported as <b>excessive data exposure</b> only when no observed JavaScript or HTML "
                        + "of the application uses it."), BorderLayout.NORTH);
        top.add(left, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(t, BorderLayout.CENTER);
        return root;
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        return new Settings(learnFromProxy.isSelected(), scopeOnly.isSelected(), reportIssues.isSelected(),
                restoreAfter.isSelected(), readBackOverride.getText(), customProps.getText(),
                (Integer) delayMs.getValue(), scanMass.isSelected());
    }

    /** Shows invalid settings next to the fields. Must be called on the EDT. */
    private void showProblems() {
        List<String> p = settings().problems();
        problem.setText(p.isEmpty() ? " " : String.join("  ", p));
    }

    private void saveSettings() {
        current = settings();
        showProblems();
        Ui.savePrefBool(api, "ps.learn", learnFromProxy.isSelected());
        Ui.savePrefBool(api, "ps.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "ps.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "ps.restore", restoreAfter.isSelected());
        Ui.savePrefBool(api, "ps.scanmass", scanMass.isSelected());
        Ui.savePref(api, "ps.readback", readBackOverride.getText());
        Ui.savePref(api, "ps.custom", customProps.getText());
        Ui.savePref(api, "ps.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; } // parsing fallback
    }

    private String statsText() {
        return "Endpoints learned: " + endpoints.size() + " | Client property names: " + usage.size()
                + " | Writes tested: " + tested.get() + " | Confirmed: " + confirmedCount.get() + " | Errors: " + errors.get();
    }

    private void updateStats() {
        Ui.later(() -> { if (stats != null) stats.setText(statsText()); });
    }

    /** Logs a failure to the Errors tab with context and counts it in the tab's status line. */
    private void fail(String context, Throwable t) {
        errors.incrementAndGet();
        if (t == null) api.logging().logToError(TAB + ": " + context);
        else api.logging().logToError(TAB + ": " + context + ": " + t, t);
        updateStats();
    }

    // ------------------------------------------------------------------ learning (handler -> worker; passive check)

    /**
     * Records which Proxy responses are worth learning from (tool, scope, method, MIME type) and hands them to the
     * worker pool. It never parses or scans bodies on the handler thread.
     */
    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            try {
                Settings s = current;
                if (s.learn() && resp.toolSource().isFromTool(ToolType.PROXY) && resp.body().length() > 0) {
                    HttpRequest req = resp.initiatingRequest();
                    if ((!s.scopeOnly() || req.isInScope()) && learnable(req.method(), resp.mimeType())) {
                        if (pending.incrementAndGet() > MAX_PENDING) {
                            pending.decrementAndGet();
                            if (queueWarned.compareAndSet(false, true))
                                log("learning queue full — some Proxy responses are skipped until it drains.");
                        } else {
                            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
                            pool.submit(() -> {
                                try {
                                    learn(rr);
                                } catch (Throwable t) {
                                    fail("learning from " + rr.request().url() + " failed", t);
                                } finally {
                                    pending.decrementAndGet();
                                }
                            });
                        }
                    }
                }
            } catch (Throwable t) {
                fail("recording a Proxy response failed", t);
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    static boolean learnable(String method, MimeType mime) {
        if (mime == MimeType.JSON) return "GET".equalsIgnoreCase(method);
        return mime == MimeType.SCRIPT || mime == MimeType.HTML;
    }

    /** Learns from one message: a JSON read model or client code. Returns the endpoint for a JSON GET, else null. */
    private Endpoint learn(HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse()) return null;
        MimeType mime = rr.response().mimeType();
        if (!learnable(rr.request().method(), mime)) return null;
        if (mime == MimeType.JSON) return learnModel(rr);
        learnUsage(rr);
        return null;
    }

    private Endpoint learnModel(HttpRequestResponse rr) {
        List<ObjectModel.Prop> props = ObjectModel.properties(Net.body(rr));
        if (props.isEmpty()) return null;
        HttpRequest req = rr.request();
        String template = ObjectModel.template("GET", req.pathWithoutQuery());
        Endpoint ep = endpoints.get(template);
        if (ep == null) {
            if (endpoints.size() >= MAX_ENDPOINTS) {
                if (capWarned.compareAndSet(false, true))
                    log("endpoint limit (" + MAX_ENDPOINTS + ") reached — new endpoint templates are no longer learned.");
                return null;
            }
            ep = endpoints.computeIfAbsent(template, t -> new Endpoint(t, req.url()));
        }
        ep.url = req.url();
        synchronized (ep.props) {
            for (ObjectModel.Prop p : props) {
                if (ep.props.size() >= MAX_PROPS_PER_ENDPOINT) break;
                ep.props.putIfAbsent(p.path(), p);
            }
        }
        if (ep.evidence == null) {
            try {
                ep.evidence = rr.copyToTempFile();
            } catch (RuntimeException e) {
                fail("could not copy the response of " + req.url() + " to a temp file (exposure rows will have no evidence)", e);
            }
        }
        updateStats();
        if (clientCodeObserved.get()) {
            evaluateExposure(ep);
        } else if (deferredNote.size() < MAX_ENDPOINTS && deferredNote.add(template) && hasSensitive(ep)) {
            log("not reporting data-exposure for " + template + " yet — no client JavaScript observed (avoids false positives).");
        }
        return ep;
    }

    private void learnUsage(HttpRequestResponse rr) {
        Set<String> names = UsageIndex.referencedNames(Net.body(rr));
        for (String n : names) {
            if (usage.size() >= MAX_USAGE_NAMES) break;
            usage.add(n);
        }
        clientCodeObserved.set(true);
        updateStats();
        // Newly observed client code can resolve properties that were deferred: re-evaluate every endpoint.
        for (Endpoint ep : endpoints.values()) evaluateExposure(ep);
    }

    private boolean hasSensitive(Endpoint ep) {
        synchronized (ep.props) {
            for (ObjectModel.Prop p : ep.props.values()) if (Sensitivity.sensitiveExposure(p.leaf(), p.inList())) return true;
        }
        return false;
    }

    /** True if the property is sensitive and no observed client code uses it (only meaningful once code was seen). */
    private boolean exposed(ObjectModel.Prop p) {
        return !usage.contains(p.leaf().toLowerCase(Locale.ROOT)) && Sensitivity.sensitiveExposure(p.leaf(), p.inList());
    }

    /** Adds a table row for each newly exposed property of an endpoint (Community and Professional alike). */
    private void evaluateExposure(Endpoint ep) {
        if (!clientCodeObserved.get()) return;
        List<ObjectModel.Prop> snapshot;
        synchronized (ep.props) { snapshot = new ArrayList<>(ep.props.values()); }
        for (ObjectModel.Prop p : snapshot) {
            if (!exposed(p)) continue;
            String key = ep.template + "|" + p.path();
            if (reportedExposure.size() >= MAX_STATUS || !reportedExposure.add(key)) continue;
            addRow("EXPOSURE", ep.url, p.path(), "returned but not used by the client", ResultsTable.ORANGE,
                    evidenceMap("Response (" + ep.template + ")", ep.evidence));
        }
    }

    /**
     * Passive scan check: learns from the message Burp passes (no request is sent) and returns an excessive-data-
     * exposure issue for each sensitive property of a JSON response that no observed client code uses.
     */
    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "PropertyScope excessive data exposure"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            Settings s = current;
            List<AuditIssue> issues = new ArrayList<>();
            try {
                if (rr == null || !rr.hasResponse() || !s.learn()) return AuditResult.auditResult();
                if (s.scopeOnly() && !rr.request().isInScope()) return AuditResult.auditResult();
                Endpoint ep = learn(rr);
                if (ep == null || !s.reportIssues() || !clientCodeObserved.get()) return AuditResult.auditResult();
                for (ObjectModel.Prop p : ObjectModel.properties(Net.body(rr))) {
                    if (exposed(p)) issues.add(exposureIssue(ep.template, p, rr));
                }
            } catch (RuntimeException e) {
                fail("passive exposure check of " + (rr == null ? "?" : rr.request().url()) + " failed", e);
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    private AuditIssue exposureIssue(String template, ObjectModel.Prop p, HttpRequestResponse rr) {
        String detail = "The response to <b>" + Text.html(template) + "</b> returns the property "
                + Issues.code(p.path()) + " (type " + Text.html(p.type()) + ", e.g. " + Issues.code(p.sample())
                + "), but no observed client JavaScript or HTML template of the application ever reads a property of "
                + "that name. The property name is sensitive" + (p.inList() ? " (personal data inside a list response)" : "")
                + ", so it is exposed to anyone who reads the raw response even though the application itself does "
                + "not use it.<br><br>PropertyScope reports this only after observing client code, so an incomplete "
                + "capture does not cause a false positive.";
        return Issues.issue(
                "Excessive data exposure: sensitive property not used by the client (PropertyScope)",
                detail,
                "Return only the properties the client needs, using a response DTO / serializer allow-list. Never "
                        + "serialise credentials, tokens, internal flags or other users' personal data into a client "
                        + "response, even when the UI hides them.",
                BG_EXPOSURE, rr, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                Issues.markResponse(rr, "\"" + leafToken(p) + "\""));
    }

    static String leafToken(ObjectModel.Prop p) {
        String path = p.path();
        int dot = path.lastIndexOf('.');
        String s = dot < 0 ? path : path.substring(dot + 1);
        return s.endsWith("[]") ? s.substring(0, s.length() - 2) : s;
    }

    // ------------------------------------------------------------------ mass assignment engine

    /**
     * One mass-assignment test of one write request. Holds the settings snapshot and the {@link Http} to send with
     * (Burp's scanner connection for active scans, {@code api.http()} for the context-menu action) and collects the
     * issues it confirms. Shared by the context-menu action and the active scan check.
     */
    private final class Run {
        final Settings s;
        final Http http;
        final int maxCandidates;
        final List<AuditIssue> issues = new ArrayList<>();

        Run(Settings s, Http http, int maxCandidates) {
            this.s = s;
            this.http = http;
            this.maxCandidates = maxCandidates;
        }

        HttpRequestResponse send(HttpRequest req) {
            HttpRequestResponse rr = Net.send(http, req);
            if (s.delayMs() > 0) Workers.sleep(s.delayMs());
            return rr;
        }

        /** One probe of a candidate set: write all injected, read the object back as the owner, classify each. */
        Probe probe(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> set) {
            Probe pr = new Probe();
            String body = owner.bodyToString();
            for (MassAssign.Candidate c : set) body = MassAssign.setPath(body, c.path(), c.injected());
            pr.write = send(owner.withBody(body));
            pr.read = send(readBack);
            String readBody = Net.body(pr.read);
            String writeBody = Net.body(pr.write);
            Object readRoot = MiniJson.tryParse(readBody);
            for (MassAssign.Candidate c : set) {
                boolean p = readRoot != null && MassAssign.matches(MassAssign.getPath(readRoot, c.path()), c.injected());
                if (p) pr.persisted.add(c);
                else if (MassAssign.present(writeBody, c.path(), c.injected())) pr.echoed.add(c);
            }
            return pr;
        }

        /** Recursively isolate which candidates persist (bisection), recording each resolved candidate's verdict. */
        void isolate(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> set,
                     Map<MassAssign.Candidate, String> verdicts, Map<MassAssign.Candidate, HttpRequestResponse[]> ev) {
            if (set.isEmpty() || Thread.currentThread().isInterrupted()) return;
            Probe pr = probe(owner, readBack, set);
            List<MassAssign.Candidate> unresolved = new ArrayList<>();
            for (MassAssign.Candidate c : set) {
                if (pr.persisted.contains(c)) { verdicts.put(c, "confirmed"); ev.put(c, new HttpRequestResponse[]{pr.write, pr.read}); }
                else if (pr.echoed.contains(c)) { verdicts.put(c, "echoed"); ev.put(c, new HttpRequestResponse[]{pr.write, pr.read}); }
                else unresolved.add(c);
            }
            if (unresolved.isEmpty()) return;
            if (unresolved.size() == set.size()) {
                if (set.size() == 1) return;                       // a single candidate that does not persist: not writable
                int mid = set.size() / 2;
                isolate(owner, readBack, new ArrayList<>(set.subList(0, mid)), verdicts, ev);
                isolate(owner, readBack, new ArrayList<>(set.subList(mid, set.size())), verdicts, ev);
            } else {
                isolate(owner, readBack, unresolved, verdicts, ev);   // strictly smaller: some were resolved
            }
        }

        /** Tests one write request. Runs on a worker or scanner thread. */
        void test(HttpRequestResponse base) {
            HttpRequest owner = base.request();
            List<MassAssign.Candidate> confirmed = new ArrayList<>();
            HttpRequest readBack = null;
            try {
                tested.incrementAndGet();
                updateStats();
                if (!s.readBackValid()) {
                    fail("mass-assignment test of " + owner.url() + " skipped: " + readBackProblem(s.readBack()), null);
                    addRow("MASS-ASSIGN", owner.url(), "—", "UNVERIFIABLE · invalid read-back setting (see the "
                            + TAB + " tab)", ResultsTable.YELLOW, evidenceMap("Write request", base));
                    return;
                }
                for (String bad : invalidNames(s.custom()))
                    api.logging().logToError(TAB + ": invalid extra candidate name skipped while testing " + owner.url() + ": " + bad);
                readBack = buildReadBack(owner, s.readBack(), null);
                if (readBack == null) {
                    addRow("MASS-ASSIGN", owner.url(), "—", "UNVERIFIABLE · no read-back could be derived",
                            null, evidenceMap("Write request", base));
                    return;
                }
                HttpRequestResponse control = send(readBack);
                if (!Net.ok(control) || Net.status(control) < 200 || Net.status(control) >= 300) {
                    addRow("MASS-ASSIGN", owner.url(), "—",
                            "UNVERIFIABLE · object not readable back (status " + Net.status(control) + ")",
                            null, evidenceMap("Read-back", control));
                    return;
                }
                List<MassAssign.Candidate> cands = MassAssign.candidates(Net.body(control), owner.bodyToString(), s.customSet());
                if (cands.isEmpty()) {
                    addRow("MASS-ASSIGN", owner.url(), "—",
                            "no candidate properties (nothing in the read model that the client omits)", null,
                            evidenceMap("Read model", control));
                    return;
                }
                if (cands.size() > maxCandidates) {
                    log("testing the first " + maxCandidates + " of " + cands.size() + " candidate properties of "
                            + owner.url() + " (scan limit; use the context-menu action to test all).");
                    cands = new ArrayList<>(cands.subList(0, maxCandidates));
                }
                String marker = Text.rand(6).toLowerCase(Locale.ROOT);
                int idx = 0;
                for (MassAssign.Candidate c : cands) c.injected = MassAssign.injection(c.type(), c.original(), "ps" + marker + (idx++));

                Map<MassAssign.Candidate, String> verdicts = new LinkedHashMap<>();
                Map<MassAssign.Candidate, HttpRequestResponse[]> ev = new LinkedHashMap<>();
                isolate(owner, readBack, cands, verdicts, ev);

                List<String> notWritable = new ArrayList<>();
                String template = templateOf(owner);
                for (MassAssign.Candidate c : cands) {
                    String v = verdicts.get(c);
                    if ("confirmed".equals(v)) {
                        confirmed.add(c);
                        confirmedCount.incrementAndGet();
                        boolean high = Sensitivity.privileged(c.leaf());
                        putCapped(writableStatus, template + "|" + c.path(), "confirmed", MAX_STATUS);
                        addRow("MASS-ASSIGN", owner.url(), c.leaf(),
                                "CONFIRMED (persisted) · writable " + Sensitivity.category(c.leaf()) + " property",
                                high ? ResultsTable.RED : ResultsTable.ORANGE, massEvidence(base, control, ev.get(c)));
                        if (s.reportIssues()) issues.add(massIssue(base, c, high, ev.get(c)));
                    } else if ("echoed".equals(v)) {
                        putCapped(writableStatus, template + "|" + c.path(), "echoed only", MAX_STATUS);
                        addRow("MASS-ASSIGN", owner.url(), c.leaf(),
                                "echoed only (not persisted) — not a finding", null, massEvidence(base, control, ev.get(c)));
                    } else {
                        putCapped(writableStatus, template + "|" + c.path(), "not writable", MAX_STATUS);
                        notWritable.add(c.leaf());
                    }
                }
                if (!notWritable.isEmpty()) {
                    addRow("MASS-ASSIGN", owner.url(), Text.truncate(String.join(", ", notWritable), 60),
                            "not writable (enforced) · " + notWritable.size() + " candidate(s)", null,
                            evidenceMap("Read model", control));
                }
            } catch (RuntimeException e) {
                fail("error testing mass assignment on " + owner.method() + " " + owner.url(), e);
            } finally {
                if (readBack != null) restore(owner, readBack, confirmed);
                updateStats();
            }
        }

        private void restore(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> confirmed) {
            if (confirmed.isEmpty()) return;
            if (!s.restore()) {
                log("restore is off — " + confirmed.size() + " injected value(s) left in place on " + owner.url());
                return;
            }
            List<String> notRestored = new ArrayList<>();
            try {
                String body = owner.bodyToString();
                boolean any = false;
                for (MassAssign.Candidate c : confirmed) {
                    if (c.original() == null) { notRestored.add(c.leaf()); continue; }
                    body = MassAssign.setPath(body, c.path(), c.original());
                    any = true;
                }
                if (any) {
                    send(owner.withBody(body));
                    HttpRequestResponse after = send(readBack);
                    Object root = MiniJson.tryParse(Net.body(after));
                    for (MassAssign.Candidate c : confirmed) {
                        if (c.original() == null) continue;
                        if (root == null || !MassAssign.matches(MassAssign.getPath(root, c.path()), c.original())) notRestored.add(c.leaf());
                    }
                }
            } catch (RuntimeException e) {
                fail("restoring original values on " + owner.url() + " failed", e);
                return;
            }
            if (notRestored.isEmpty()) {
                log("restored " + confirmed.size() + "/" + confirmed.size() + " original value(s) after the mass-assignment test on " + owner.url());
            } else {
                fail("restore incomplete on " + owner.url() + ": " + notRestored.size() + "/" + confirmed.size()
                        + " original value(s) not restored (" + String.join(", ", notRestored) + ") — check the object manually", null);
                addRow("MASS-ASSIGN", owner.url(), Text.truncate(String.join(", ", notRestored), 60),
                        "restore incomplete · " + notRestored.size() + "/" + confirmed.size()
                                + " original value(s) not restored — check the object manually", ResultsTable.YELLOW,
                        evidenceMap("Write request", null));
            }
        }
    }

    /** One probe of a candidate set and its outcome. */
    private static final class Probe {
        final Set<MassAssign.Candidate> persisted = new LinkedHashSet<>();
        final Set<MassAssign.Candidate> echoed = new LinkedHashSet<>();
        HttpRequestResponse write;
        HttpRequestResponse read;
    }

    private AuditIssue massIssue(HttpRequestResponse base, MassAssign.Candidate c, boolean high, HttpRequestResponse[] e) {
        String detail = "The write <b>" + Text.html(base.request().method() + " " + base.request().url()) + "</b> accepted the "
                + "property " + Issues.code(c.path()) + ", which the client never sends but the endpoint's own read model "
                + "returns. PropertyScope injected a changed value and then <b>read the object back with the same session</b>: "
                + "the injected value had persisted, which proves the property is mass-assignable.<br><br>It is a "
                + Text.html(Sensitivity.category(c.leaf()).isEmpty() ? "user-selected" : Sensitivity.category(c.leaf()))
                + " property. The evidence requests (the write and the owner read-back) are attached.";
        return Issues.issue(
                "Mass assignment: property writable although the client never sends it (PropertyScope)",
                detail,
                "Bind request bodies to an explicit allow-list of fields (a DTO), never the model directly. Reject "
                        + "unknown properties, and enforce authorization server-side on privilege, ownership and "
                        + "financial fields before applying a change.",
                BG_MASS, base, high ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                base, e == null ? null : e[0], e == null ? null : e[1]);
    }

    /** Context-menu action: runs on the worker pool with settings captured on the EDT. */
    void testFromMenu(HttpRequestResponse base, Settings s) {
        Run run = new Run(s, api.http(), Integer.MAX_VALUE);
        run.test(base);
        for (AuditIssue i : run.issues) {
            try {
                // A manual test is not a scanner task, so its confirmed findings are added to the site map.
                api.siteMap().add(i);
            } catch (RuntimeException e) {
                fail("could not add the issue for " + i.baseUrl() + " to the site map (Burp issues need Burp Suite "
                        + "Professional; the result is still in the " + TAB + " table)", e);
            }
        }
    }

    /**
     * Active scan check (Burp Suite Professional), off by default: when "Also run the mass-assignment test in active
     * scans" is ticked and restore is on, Burp's scanner runs the same engine on PUT / PATCH requests with a JSON
     * object body, testing at most {@link #MAX_SCAN_CANDIDATES} candidates, and Burp manages scheduling,
     * de-duplication and the issue lifecycle. POST (which may create objects) and DELETE are never tested by the scanner.
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "PropertyScope verified mass assignment"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            if (!s.scanMass() || !s.restore() || base == null || base.request() == null
                    || !scannable(base.request()) || !s.readBackValid())
                return AuditResult.auditResult();
            Run run = new Run(s, http, MAX_SCAN_CANDIDATES);
            run.test(base);
            return AuditResult.auditResult(run.issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    /** Requests the active scan check may test: PUT / PATCH with a JSON object body. */
    static boolean scannable(HttpRequest req) {
        String m = req.method().toUpperCase(Locale.ROOT);
        return (m.equals("PUT") || m.equals("PATCH")) && isJsonObjectBody(req);
    }

    // ------------------------------------------------------------------ read-back request

    /** Build the GET that reads the written object back, keeping the owner's own headers (same session). */
    static HttpRequest buildReadBack(HttpRequest write, String override, String location) {
        String path;
        if (override != null && !override.isBlank()) {
            String o = override.trim();
            path = o.toLowerCase(Locale.ROOT).startsWith("http") ? pathFromUrl(o) : o;
        } else if (location != null && !location.isBlank()) {
            path = location.startsWith("http") ? pathFromUrl(location) : location.trim();
        } else {
            path = write.pathWithoutQuery();
        }
        if (path == null || path.isEmpty()) return null;
        HttpRequest r = write.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        return r;
    }

    static String pathFromUrl(String url) {
        int s = url.indexOf("://");
        if (s < 0) return url;
        int slash = url.indexOf('/', s + 3);
        return slash < 0 ? "/" : url.substring(slash);
    }

    private String templateOf(HttpRequest req) {
        return ObjectModel.template("GET", req.pathWithoutQuery());
    }

    // ------------------------------------------------------------------ matrix / rows / helpers

    Matrix matrix() {
        List<Matrix.Entry> entries = new ArrayList<>();
        for (Endpoint ep : endpoints.values()) {
            List<ObjectModel.Prop> snapshot;
            synchronized (ep.props) { snapshot = new ArrayList<>(ep.props.values()); }
            for (ObjectModel.Prop p : snapshot) {
                boolean used = usage.contains(p.leaf().toLowerCase(Locale.ROOT));
                String w = writableStatus.getOrDefault(ep.template + "|" + p.path(), "untested");
                entries.add(new Matrix.Entry(ep.template, p.path(), p.type(), used, w));
            }
        }
        return new Matrix(entries);
    }

    private void exportMatrix() {
        Matrix m = matrix();
        if (m.size() == 0) {
            JOptionPane.showMessageDialog(Ui.frame(api), "No object models learned yet. Browse the application through Burp first.");
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("propertyscope-matrix.html"));
        if (fc.showSaveDialog(Ui.frame(api)) != JFileChooser.APPROVE_OPTION) return;
        File f = fc.getSelectedFile();
        String name = f.getName().toLowerCase(Locale.ROOT);
        String content = name.endsWith(".md") ? m.markdown() : name.endsWith(".csv") ? m.csv() : m.html();
        try {
            java.nio.file.Files.writeString(f.toPath(), content, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ex) {
            fail("exporting the property matrix to " + f + " failed", ex);
            JOptionPane.showMessageDialog(Ui.frame(api), "Export failed: " + ex.getMessage());
        }
    }

    private LinkedHashMap<String, HttpRequestResponse> evidenceMap(String label, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        return m;
    }

    private LinkedHashMap<String, HttpRequestResponse> massEvidence(HttpRequestResponse base, HttpRequestResponse control, HttpRequestResponse[] e) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Owner write (original)", base);
        if (control != null) m.put("Control read model", control);
        if (e != null && e[0] != null) m.put("Injected write", e[0]);
        if (e != null && e[1] != null) m.put("Owner read-back", e[1]);
        return m;
    }

    private void addRow(String kind, String endpoint, String property, String verdict, Color color,
                        LinkedHashMap<String, HttpRequestResponse> msgs) {
        ResultsTable t = table;
        if (t == null) return; // the tab is still being built
        t.add(new Object[]{counter.incrementAndGet(), kind, Text.truncate(endpoint, 200), property, verdict}, color, msgs);
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

    static boolean isWrite(HttpRequest req) {
        switch (req.method().toUpperCase(Locale.ROOT)) {
            case "POST": case "PUT": case "PATCH": return true;
            default: return false;
        }
    }

    static boolean isJsonObjectBody(HttpRequest req) {
        String ct = req.headerValue("Content-Type");
        String b = req.bodyToString().trim();
        boolean json = (ct != null && ct.toLowerCase(Locale.ROOT).contains("json")) || b.startsWith("{");
        return json && MiniJson.asObject(MiniJson.tryParse(req.bodyToString())) != null;
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> writes = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && isWrite(rr.request()) && isJsonObjectBody(rr.request())) writes.add(rr);
            if (writes.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("PropertyScope: test mass assignment (" + writes.size() + ", read-back verified)");
            item.addActionListener(e -> {
                Settings s = settings();   // captured on the EDT
                current = s;
                for (HttpRequestResponse rr : writes) {
                    Workers.run(api, pool, () -> {
                        HttpRequestResponse b = Net.ok(rr) ? rr : Net.send(api, rr.request());
                        if (b == null) {
                            fail("mass-assignment test skipped: the selected request to " + rr.request().url()
                                    + " could not be sent", null);
                            return;
                        }
                        testFromMenu(b, s);
                    });
                }
            });
            return List.of(item);
        }
    }
}
