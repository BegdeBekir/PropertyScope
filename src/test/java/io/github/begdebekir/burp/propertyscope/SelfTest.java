package io.github.begdebekir.burp.propertyscope;

import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Offline unit tests of the pure logic: path normalisation, object-model property discovery, the front-end usage
 * index, the sensitivity dictionary, and the mass-assignment helpers (candidate selection, injection, set/get on a
 * JSON body, and the persisted-vs-echoed decision). Request-level behaviour is covered by the end-to-end test.
 */
public final class SelfTest {

    public static void main(String[] args) {
        // ---- path normalisation -> endpoint templates
        T.eq("numeric id normalised", "/api/users/{id}", ObjectModel.normalizePath("/api/users/42"));
        T.eq("uuid normalised", "/api/users/{id}", ObjectModel.normalizePath("/api/users/550e8400-e29b-41d4-a716-446655440000"));
        T.eq("hash normalised", "/files/{id}", ObjectModel.normalizePath("/files/9f86d081884c7d659a2feaa0c55ad015"));
        T.eq("query dropped", "/api/me", ObjectModel.normalizePath("/api/me?x=1"));
        T.eq("plain word kept", "/api/me", ObjectModel.normalizePath("/api/me"));
        T.eq("template adds method", "GET /api/users/{id}", ObjectModel.template("get", "/api/users/42?z=1"));
        T.check("short word is not an id", !ObjectModel.isId("me"));
        T.check("pure number is an id", ObjectModel.isId("12345"));

        // ---- object-model property discovery
        String me = "{\"id\":7,\"name\":\"Alice\",\"email\":\"a@b.com\",\"avatar\":\"x.png\","
                + "\"role\":\"user\",\"isAdmin\":false,\"passwordHash\":\"deadbeef\",\"mfaSecret\":\"JBSWY3\",\"balance\":120}";
        List<ObjectModel.Prop> props = ObjectModel.properties(me);
        T.check("name discovered", props.stream().anyMatch(p -> p.leaf().equals("name")));
        T.check("passwordHash discovered", props.stream().anyMatch(p -> p.leaf().equals("passwordHash")));
        T.check("isAdmin typed boolean", props.stream().anyMatch(p -> p.leaf().equals("isAdmin") && p.type().equals("boolean")));
        T.check("balance typed number", props.stream().anyMatch(p -> p.leaf().equals("balance") && p.type().equals("number")));
        T.eq("nine properties", 9, props.size());

        String nested = "{\"user\":{\"profile\":{\"bio\":\"hi\"}},\"items\":[{\"email\":\"x@y.z\"}]}";
        List<ObjectModel.Prop> np = ObjectModel.properties(nested);
        T.check("nested path built", np.stream().anyMatch(p -> p.path().equals("user.profile.bio")));
        T.check("array path uses []", np.stream().anyMatch(p -> p.path().equals("items[].email") && p.inList()));

        // ---- usage index
        Set<String> used = UsageIndex.referencedNames(
                "const {id, name} = user; render(user.email); el['avatar']=1; const r = user?.email; `${user.name}`;");
        T.check("member access captured", used.contains("email"));
        T.check("destructuring captured", used.contains("id") && used.contains("name"));
        T.check("bracket access captured", used.contains("avatar"));
        T.check("unused property absent from index", !used.contains("passwordhash") && !used.contains("isadmin"));
        T.check("mustache binding captured", UsageIndex.referencedNames("<span>{{ displayName }}</span>").contains("displayname"));

        // ---- sensitivity dictionary
        T.check("passwordHash is exposure-sensitive", Sensitivity.sensitiveExposure("passwordHash", false));
        T.check("mfaSecret is exposure-sensitive", Sensitivity.sensitiveExposure("mfaSecret", false));
        T.check("role is exposure-sensitive", Sensitivity.sensitiveExposure("role", false));
        T.check("name is not exposure-sensitive", !Sensitivity.sensitiveExposure("name", false));
        T.check("email alone is not exposure-sensitive", !Sensitivity.sensitiveExposure("email", false));
        T.check("email inside a list is exposure-sensitive", Sensitivity.sensitiveExposure("email", true));
        T.check("isAdmin is privileged (High)", Sensitivity.privileged("isAdmin"));
        T.check("balance is privileged (financial)", Sensitivity.privileged("balance"));
        T.check("ownerId is privileged (ownership)", Sensitivity.privileged("ownerId"));
        T.check("name is not privileged", !Sensitivity.privileged("name"));
        T.eq("category privilege", "privilege", Sensitivity.category("role"));
        T.eq("category financial", "financial", Sensitivity.category("balance"));

        // ---- mass-assignment candidate selection: read model minus write body, interesting only
        String writeBody = "{\"name\":\"new name\"}";
        List<MassAssign.Candidate> cands = MassAssign.candidates(me, writeBody, Set.of());
        T.check("role is a candidate", cands.stream().anyMatch(c -> c.leaf().equals("role")));
        T.check("isAdmin is a candidate", cands.stream().anyMatch(c -> c.leaf().equals("isAdmin")));
        T.check("balance is a candidate", cands.stream().anyMatch(c -> c.leaf().equals("balance")));
        T.check("name is NOT a candidate (client sends it)", cands.stream().noneMatch(c -> c.leaf().equals("name")));
        T.check("email is NOT a candidate (benign)", cands.stream().noneMatch(c -> c.leaf().equals("email")));
        T.check("passwordHash is NOT a mass-assign candidate", cands.stream().noneMatch(c -> c.leaf().equals("passwordHash")));
        T.check("original value captured for a candidate",
                cands.stream().filter(c -> c.leaf().equals("role")).findFirst().orElseThrow().original().equals("user"));
        List<MassAssign.Candidate> custom = MassAssign.candidates(me, writeBody, Set.of("avatar"));
        T.check("custom list adds an otherwise-benign candidate", custom.stream().anyMatch(c -> c.leaf().equals("avatar")));

        // ---- injection values
        T.eq("boolean flips", Boolean.TRUE, MassAssign.injection("boolean", Boolean.FALSE, "m"));
        T.eq("boolean flips the other way", Boolean.FALSE, MassAssign.injection("boolean", Boolean.TRUE, "m"));
        T.eq("number distinctive", 909909909L, MassAssign.injection("number", 5L, "m"));
        T.check("number avoids clashing with original", !MassAssign.injection("number", 909909909L, "m").equals(909909909L));
        T.eq("string uses the marker", "m", MassAssign.injection("string", "old", "m"));

        // ---- set / get on a JSON body
        String marked = MassAssign.setPath(writeBody, "role", "admin");
        Map<String, Object> obj = MiniJson.asObject(MiniJson.parse(marked));
        T.eq("value set at top-level path", "admin", obj.get("role"));
        T.eq("existing field untouched", "new name", obj.get("name"));
        String nestedSet = MassAssign.setPath("{\"a\":1}", "b.c", "v");
        T.eq("nested path created", "v", MassAssign.getPath(MiniJson.parse(nestedSet), "b.c"));
        T.check("getPath returns null for an absent path", MassAssign.getPath(MiniJson.parse(me), "nope.missing") == null);

        // ---- persisted vs echoed decision
        String readBackPersisted = "{\"id\":7,\"role\":\"admin\",\"isAdmin\":true,\"balance\":909909909}";
        Object root = MiniJson.parse(readBackPersisted);
        T.check("persisted boolean matches injected", MassAssign.matches(MassAssign.getPath(root, "isAdmin"), Boolean.TRUE));
        T.check("persisted number matches injected", MassAssign.matches(MassAssign.getPath(root, "balance"), 909909909L));
        T.check("persisted string matches injected", MassAssign.matches(MassAssign.getPath(root, "role"), "admin"));
        T.check("non-match detected", !MassAssign.matches(MassAssign.getPath(root, "role"), "user"));
        T.check("echo detected in a write response but no read-back persistence",
                MassAssign.present("{\"ok\":true,\"role\":\"admin\"}", "role", "admin"));
        T.check("no echo when response does not contain the value",
                !MassAssign.present("{\"ok\":true}", "role", "admin"));

        // ---- extension name (BApp Store: descriptive suffix)
        T.check("name has a descriptive suffix", PropertyScopeExtension.NAME.startsWith("PropertyScope \u2013 ")
                && PropertyScopeExtension.NAME.contains("Mass Assignment"));
        T.eq("tab keeps the short name", "PropertyScope", PropertyScopeExtension.TAB);

        // ---- settings validation
        T.check("blank read-back is valid", PropertyScopeExtension.readBackProblem("") == null);
        T.check("absolute path read-back is valid", PropertyScopeExtension.readBackProblem("/api/items/1") == null);
        T.check("full URL read-back is valid", PropertyScopeExtension.readBackProblem("https://h.example/api/me") == null);
        T.check("relative read-back is invalid", PropertyScopeExtension.readBackProblem("api/me") != null);
        T.check("URL without host is invalid", PropertyScopeExtension.readBackProblem("https:///x") != null);
        T.check("read-back with spaces is invalid", PropertyScopeExtension.readBackProblem("/a b") != null);
        T.eq("invalid candidate names listed", List.of("bad name", "1x"), PropertyScopeExtension.invalidNames("role, bad name, 1x, owner_id"));
        T.check("valid candidate names accepted", PropertyScopeExtension.invalidNames("role, owner_id, $ref, a.b-c").isEmpty());
        PropertyScopeExtension.Settings st = new PropertyScopeExtension.Settings(true, true, true, true, "api/me",
                "tier, bad name", 0, false);
        T.check("settings snapshot reports both problems", st.problems().size() == 2);
        T.check("invalid read-back makes the snapshot unverifiable", !st.readBackValid());
        T.check("custom set keeps valid names only", st.customSet().contains("tier") && !st.customSet().contains("bad name"));
        T.check("defaults are valid", PropertyScopeExtension.Settings.DEFAULTS.problems().isEmpty());
        T.check("active-scan mass assignment is off by default", !PropertyScopeExtension.Settings.DEFAULTS.scanMass());

        // ---- bounded caches
        Map<String, String> capped = new java.util.HashMap<>();
        T.check("put under the cap", PropertyScopeExtension.putCapped(capped, "a", "1", 2));
        T.check("put second under the cap", PropertyScopeExtension.putCapped(capped, "b", "1", 2));
        T.check("new key over the cap refused", !PropertyScopeExtension.putCapped(capped, "c", "1", 2) && capped.size() == 2);
        T.check("existing key updated at the cap", PropertyScopeExtension.putCapped(capped, "a", "2", 2) && "2".equals(capped.get("a")));

        // ---- what the recorder hands to the worker
        T.check("JSON GET is learnable", PropertyScopeExtension.learnable("GET", burp.api.montoya.http.message.MimeType.JSON));
        T.check("JSON POST is not learned as a read model", !PropertyScopeExtension.learnable("POST", burp.api.montoya.http.message.MimeType.JSON));
        T.check("script is learnable", PropertyScopeExtension.learnable("GET", burp.api.montoya.http.message.MimeType.SCRIPT));
        T.check("images are ignored", !PropertyScopeExtension.learnable("GET", burp.api.montoya.http.message.MimeType.IMAGE_PNG));

        T.done();
    }
}
