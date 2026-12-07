"""Response signatures used by passive and active checks."""
import re

SQL_ERRORS = {
    "MySQL": re.compile(r"You have an error in your SQL syntax|mysql_fetch_|mysqli?_(?:query|num_rows)|Warning:.*mysql|MySqlException|com\.mysql\.jdbc", re.I),
    "PostgreSQL": re.compile(r"PostgreSQL.*?ERROR|pg_query\(\)|PSQLException|syntax error at or near|unterminated quoted string at or near", re.I),
    "MSSQL": re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|SQL Server.*Driver|System\.Data\.SqlClient\.SqlException|Incorrect syntax near", re.I),
    "Oracle": re.compile(r"\bORA-\d{5}\b|Oracle error|quoted string not properly terminated", re.I),
    "SQLite": re.compile(r"SQLITE_ERROR|sqlite3\.OperationalError|SQLite/JDBCDriver|unrecognized token:|near \".{1,40}\": syntax error", re.I),
    "Generic SQL": re.compile(r"SQLSTATE\[\w+\]|ODBC (?:Driver|SQL)|JDBC|Hibernate.*?Exception|unterminated string literal|SQL syntax.*?error", re.I),
}

STACK_TRACES = {
    "Python traceback": re.compile(r"Traceback \(most recent call last\)"),
    "Java stack trace": re.compile(r"\b(?:java|javax|org\.springframework|org\.apache)\.[\w.$]+(?:Exception|Error)\b[\s\S]{0,400}?\bat [\w.$]+\([\w]+\.java:\d+\)"),
    ".NET exception": re.compile(r"(?:Server Error in '[^']*' Application|System\.[\w.]+Exception:|at System\.Web\.|\[HttpException)"),
    "PHP error": re.compile(r"<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)</b>:\s|PHP (?:Fatal error|Warning|Notice|Parse error):"),
    "Node.js stack": re.compile(r"\n\s+at [\w.<>\[\] ]+ \((?:/|[A-Z]:\\)[^)]+\.(?:js|ts|mjs):\d+:\d+\)|\(node:internal/"),
    "Ruby stack": re.compile(r"\.rb:\d+:in `|ActionController::RoutingError|ActiveRecord::\w+Error"),
    "Go panic": re.compile(r"goroutine \d+ \[running\]|panic: runtime error"),
}

DEBUG_PAGES = {
    "Django DEBUG=True": re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>"),
    "Werkzeug interactive debugger": re.compile(r"Werkzeug Debugger|<div class=\"debugger\">|__debugger__=yes"),
    "Laravel/Ignition debug page": re.compile(r"Whoops! There was an error|ignition-[\w-]+|Illuminate\\\\[A-Z]\w+\\\\"),
    "Symfony debug toolbar/profiler": re.compile(r"sf-toolbar|Symfony Profiler|symfony/debug"),
    "Rails development error page": re.compile(r"Action Controller: Exception caught|<h1>Routing Error</h1>"),
    "Spring Boot Whitelabel error page": re.compile(r"Whitelabel Error Page"),
    "ASP.NET detailed errors": re.compile(r"<b> Description: </b>An unhandled exception occurred|Version Information:</b>&nbsp;Microsoft \.NET Framework"),
    "Express/Node development error": re.compile(r"<pre>(?:Error|TypeError|ReferenceError): [^<]+<br> &nbsp; &nbsp;at "),
    "PHP xdebug output": re.compile(r"xdebug-error|class=\"xdebug"),
}

PATH_DISCLOSURE = re.compile(
    r"(?:[A-Z]:\\(?:inetpub|wamp64|wamp|xampp|Users|Program Files|www|htdocs)\\[\w\\. -]{3,120}|"
    r"/(?:var/www|home/[\w.-]+|usr/local/(?:lib|www)|srv|opt/[\w.-]+|app)/[\w./-]{3,120}\.(?:php|py|rb|js|ts|java|go|cs|jsp|aspx?))")

SECRETS = {
    # No capturing group: callers treat group 1 as the secret value (see Generic credential assignment), and a group
    # around the prefix made them mask and hash only "AKIA" while the rest of the key stayed in the finding.
    "AWS access key ID": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "Private key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    "Slack token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    "Stripe live secret key": re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    "SendGrid API key": re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b"),
    "Twilio API key": re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    # Cataphract's own credentials: org API keys (ctph_), CLI access (ctpa_) and refresh (ctpr_) tokens.
    "Cataphract token": re.compile(r"\bctp[hapr]_[a-f0-9]{16}_[A-Za-z0-9_-]{30,60}"),
    "Generic credential assignment": re.compile(
        r"""(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?pass(?:word)?|password)\b\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{16,})["']"""),
}

DIR_LISTING = re.compile(r"<title>\s*Index of /|<h1>Index of /|Directory listing for /|\[To Parent Directory\]|<title>Directory Listing", re.I)

DEFAULT_PAGES = {
    "Apache default page": re.compile(r"Apache2 (?:Ubuntu|Debian) Default Page|It works!</h1>", re.I),
    "nginx default page": re.compile(r"<title>Welcome to nginx!</title>"),
    "IIS default page": re.compile(r"<title>IIS Windows Server</title>|iisstart\.png"),
    "Tomcat default page": re.compile(r"If you're seeing this, you've successfully installed Tomcat"),
}


def mask(s: str) -> str:
    if len(s) <= 8:
        return "****"
    return s[:4] + "*" * min(12, len(s) - 8) + s[-4:]
