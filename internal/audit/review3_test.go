package audit

import (
	"encoding/base64"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A disk that is slow to take an entry holds up the request the entry is of,
// and nothing else: the log is read, asked whether it is ready and written to
// by others meanwhile.
func TestASlowDiskHoldsUpOnlyWhoWaitsForIt(t *testing.T) {
	l := newLog(t)
	l.Record(change(0))
	slow, reached := make(chan struct{}), make(chan struct{}, 1)
	var first atomic.Bool
	l.opts.sync = func(f *os.File) error {
		if first.CompareAndSwap(false, true) {
			reached <- struct{}{}
			<-slow
		}
		return f.Sync()
	}
	written := make(chan struct{})
	go func() {
		l.Record(change(1))
		close(written)
	}()
	<-reached
	rest := make(chan int)
	go func() {
		l.Record(change(2))
		_ = l.Ready()
		_ = l.Spent("root")
		_ = l.Usage()
		rest <- len(l.all(Query{}))
	}()
	select {
	case n := <-rest:
		if n != 3 {
			t.Errorf("%d entries are read while the disk is waited for, want 3", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the log waits for the disk with whoever wrote to it")
	}
	select {
	case <-written:
		t.Error("the entry was answered before it was on the disk")
	default:
	}
	close(slow)
	<-written
}

// The third review's shapes of a credential that were written down: each is
// withheld now.
func TestScrubWithholdsTheThirdReviewsShapes(t *testing.T) {
	for _, in := range []string{
		"Bearer SECRETabcdefgh", "bearer: SECRETabc", "Authorization: Bearer SECRETshort",
		"password: \"SECRET two words\"", "password\t=\tSECRETtab", "password = SECRETspaced", "password:\n  SECRETnext", "password: |\n  SECRETblock",
		"passwd=SECRETpw", "PGPASSWORD=SECRETpg", "DB_PASS=SECRETpass", "MYSQL_ROOT_PASSWORD: SECRETroot",
		"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nSECRETssh2body\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGSECRETpgp\n-----END PGP PRIVATE KEY BLOCK-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----",
		"PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 14\nSECRETputty",
		"Cookie: theme=dark; sid=SECRETsid", "Set-Cookie: JSESSIONID=SECRETjsess; Path=/", "X-Amz-Security-Token: SECRETamz", "x-api-key:SECRETnospace",
		"https://hooks.slack.com/services/T000/B000/SECRETslack", "hooks.slack.com/services/T000/B000/SECRETslackNoScheme",
		"mysql://root:SECRETpw@db/x", "root:SECRETpw@tcp(db:3306)/x", "amqp://guest:SECRETpw@mq:5672/",
		"sshpass -p SECRETsshpass ssh host", "docker login -u bob -p SECRETdocker reg",
		"api_key: SECRETyaml", "secret: SECRETyaml", "key=SECRETkey", "passcode=SECRETcode",
		"client_secret=SECRETcs&grant_type=x", "{\"auth\":\"dXNlcjpTRUNSRVQ=SECRET\"}", "'password': 'SECRETpy'", "{'password': 'SECRETpy'}", "password=>SECRETruby", "password := SECRETgo", "PASSWORD=\"SECRET q\"",
		"ｐａｓｓｗｏｒｄ＝SECRETwide", "pass\u200bword=SECRETzw",
		"https://docs.example.com/guide?sslkey=SECRETquery",
	} {
		for _, hostOnly := range []bool{true, false} {
			if out := Scrub(in, hostOnly); strings.Contains(out, "SECRET") {
				t.Errorf("Scrub(%q, %v) = %q", in, hostOnly, out)
			}
		}
	}
	// As the items of a command line.
	for _, args := range [][]string{{"sshpass", "-p", "SECRETx", "ssh"}, {"docker", "login", "-u", "bob", "-p", "SECRETy"}, {"--token", "SECRETabc"}, {"--db-password", "SECRETlower"}} {
		if out := strings.Join(ScrubArgs(args), " "); strings.Contains(out, "SECRET") {
			t.Errorf("ScrubArgs(%q) = %q", args, out)
		}
	}
}

// And the texts it found changed that are no credential: each is written as
// it was. These are what a security product's policies are made of.
func TestScrubLeavesTheThirdReviewsTextsAlone(t *testing.T) {
	for _, in := range []string{
		"Uses Basic authentication.", "send a Bearer token.", "HTTP Basic auth2 is off", "basic v1.2 tier",
		"Uses Basic authentication. See https://docs.example.com/guide/tokens?id=7",
		"--anonymous-auth=false", "--enable-bootstrap-token-auth=true", "--authorization-mode=Node,RBAC", "--disable-auth true", "--token-ttl 24h", "--skip-secrets=true", "kubectl get secrets -n prod",
		"--client-secret /etc/x/file", "-auth optional", "--password-stdin",
		"a == '--anonymous-auth=true'))", "--anonymous-auth=false is required; run with --user 1000:1000",
		"docker run -u 1000:1000 nginx", "--user 0:0", "chown -u root:wheel",
		"request.userInfo.username == 'oidc:alice@example.com'", "mailto:ops@example.com", "contact sec:oncall@example.com", "object.spec.subjects.exists(s, s.name == \"system:serviceaccount:kube-system:default\")",
		"registry:5000/team/app@sha256:feedbeef", "app:1.2@sha512:abc", "localhost:5000/app:1.2", "git@github.com:org/repo.git", "user@host:path",
		"auth=enabled", "access=public", "--network-access=public", "pin=3", "spin=2", "session=sticky", "secret=regcred", "token=required", "object.metadata.labels['auth']=='on'", "selector: app=web,tier=auth",
		"labels.token=x", "maxTokens=5", "params.replicas=3,auth=none", "object.spec.token == params.token", "token != 'x'",
		"token: required", "secret: mounted", "auth: none", "Authorization: required", "password: must not be set", "note; token: required", "cookie: required", "password: none", "password = <password>", "PASSWORD=$(DB_PASSWORD)",
		"path: /api/v1/login?token=.*", "/healthz?access=1", "https://docs.example.com/runbooks/quarantine", "see http://169.254.169.254/latest/meta-data/", "object.spec.url.startsWith('https://charts.example.com/stable/')",
		"sk-learn-notebook-runner-prod-01", "risk-assessment-policy-for-production", "eyJustAName.withdots.andmore",
		"automountServiceAccountTokenForPodsInNamespace123", "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "pod-template-hash=7d9c8b6f5d",
		"AllowPrivilegeEscalationContainer2RunAsNonRootV1Beta3", "requiredDuringSchedulingIgnoredDuringExecution1A2b3C4d",
		"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSURCVENDQWUyZ0F3SUJBZ0lJ", "k8s:io.kubernetes.pod.namespace=kube-system",
		"CN=svc-sentinel,OU=Service Accounts,DC=corp,DC=example,DC=com", "(&(objectClass=user)(sAMAccountName=svc))", "CORP\\svc-sentinel", "svc@corp.example.com",
		"10.0.0.0/8, 192.168.0.0/16", "cron: 0 3 * * *", "expected ',' or ']'", "ก\u200dข and a\u200d😀",
	} {
		if out := Scrub(in, false); out != in {
			t.Errorf("Scrub(%q) = %q", in, out)
		}
	}
	// As the values a tracing policy matches arguments by.
	args := []string{"--anonymous-auth=false", "--user 0:0", "auth=enabled", "sk-learn-notebook-runner-prod-01", "--token", "required"}
	if out := ScrubArgs(args); strings.Join(out, "|") != strings.Join(args, "|") {
		t.Errorf("ScrubArgs: %q", out)
	}
	// A certificate in base64 is kept; a key in base64 beside it is not.
	both := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n"))
	if out := Scrub("caBundle: "+both, false); out != "caBundle: "+Withheld {
		t.Errorf("a key in base64: %q", out)
	}
}

// What Scrub is known not to recognise, as the documentation lists it. When
// one of these comes to be withheld, the list there is to be shortened.
func TestScrubDoesNotRecognise(t *testing.T) {
	for _, in := range []string{
		"password is SECRETpw", "token SECRETtokenword", "apikey SECRETapikey", "AUTH SECRETredis", "mysql -pSECRETmysql",
		"token=hunter", "secret: hunter2", "curl -u bob:hunter", "x: SECRETneutral", "code=SECRETcode",
		"datadog 0123456789abcdef0123456789abcdef", "uuid key 123e4567-e89b-12d3-a456-426614174000",
		"htpasswd -b file user SECRETht", "echo SECRETb64 | base64 -d", "Bearer abc12",
		"p\u0430ssword=SECRETcyr", "Password%3DSECRETenc", "password&#61;SECRETent",
		"root:hunter@db.example.com", "/srv/SECRETpath/file", "SECRETHOST.example.com",
	} {
		if out := Scrub(in, false); out != in {
			t.Errorf("Scrub(%q) = %q: it is recognised now", in, out)
		}
	}
}

// A value that is withheld is still a value that changed: the entry names the
// field, says something was withheld there, and says that it changed.
func TestAWithheldValueStillShowsItChanged(t *testing.T) {
	tree := func(note string) any {
		return Tree(map[string]any{"metadata": map[string]any{"annotations": map[string]any{"conn": note}}})
	}
	changes, _ := Diff(tree("host=db password = First-One-1"), tree("host=db password = Second-One-2"), nil)
	if len(changes) != 1 {
		t.Fatalf("changes: %+v", changes)
	}
	c := changes[0]
	if c.Path != "metadata.annotations.conn" || c.Secret != "changed" || *c.Before != "host=db password = "+Withheld || *c.After != *c.Before {
		t.Errorf("%s: %q → %q (%s)", c.Path, *c.Before, *c.After, c.Secret)
	}
	for _, side := range []string{"host=db password = First-One-1", "host=db password = Second-One-2"} {
		out, ok := Render(tree(side), nil)
		if !ok || !strings.Contains(out, "conn: host=db password = "+Withheld) || strings.Contains(out, "-One-") {
			t.Errorf("the object whole: %q", out)
		}
	}
	// What is withheld beside what is not: the rest shows its change as it is.
	changes, _ = Diff(tree("host=db1 password = First-One-1"), tree("host=db2 password = Second-One-2"), nil)
	if c := changes[0]; *c.Before != "host=db1 password = "+Withheld || *c.After != "host=db2 password = "+Withheld || c.Secret != "" {
		t.Errorf("%q → %q (%s)", *c.Before, *c.After, c.Secret)
	}
}
