"""
What each flaw means and how to fix it, in short plain words.

One table for the whole project: the report page, the PDF, tickets and the MCP server all read it.
An entry with a `title` pattern is used only for findings of that type whose title matches it, and
is listed before the general entry for the type.
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from core.models import VulnType
from intelligence.taxonomy import get_taxonomy, infer_taxonomy_from_text


@dataclass(frozen=True)
class Explanation:
    """Headline, cause, consequence, what it costs you, and the fix."""
    types: Tuple[str, ...]
    headline: str
    broken: str
    attacker: str
    impact: str
    fix: str
    title: Optional[str] = None


GENERIC = Explanation(
    (VulnType.GENERIC.value,), "Possible weakness",
    "The scanner saw a response that a well protected app would not give.",
    "What an attacker could do depends on the page. The technical details show what the scanner saw.",
    "Unknown until someone looks at it",
    "Open the technical details, repeat the request, and decide whether the response is intended.")

_T = VulnType
_ACCESS = (_T.IDOR.value, _T.BOLA_IDOR.value)

EXPLANATIONS: List[Explanation] = [
    # Matched by title, whichever scanner reported them
    Explanation((), "Standard file, nothing to fix",
                "The file robots.txt tells search engines which pages to skip. Most sites have one.",
                "Anyone can read it, so it can point to pages you would rather not advertise.",
                "None by itself",
                "Check that it does not list private pages. Protect those pages with a login instead.", title=r"robots\.txt"),
    Explanation((), "Session cookie is not fully protected",
                "The cookie that keeps people signed in lacks a flag that limits who can read or send it.",
                "Without HttpOnly a script can read the cookie. Without SameSite another website can send requests as the visitor.",
                "Someone else can use a visitor's session",
                "Set HttpOnly, SameSite=Lax and, on HTTPS, Secure on the session cookie.", title=r"cookie"),
    Explanation((), "API documentation is public",
                "Anyone can open the page that describes your API.",
                "An attacker gets a ready list of addresses and parameters to try.",
                "Attacks are easier to plan",
                "Turn the documentation off in production, or put it behind a login.",
                title=r"api documentation|swagger|openapi|api-docs"),

    # Injection
    Explanation((_T.SQLI.value,), "Login can be skipped",
                "The username is placed straight into the database query that checks the password.",
                "An attacker can sign in as any user, including an administrator, without a password.",
                "Any account can be taken over",
                "Use a parameterized query in the login code, so the username is never part of the SQL text.", title=r"login bypass"),
    Explanation((_T.SQLI.value,), "Database is open to visitors",
                "Text from a visitor is placed straight into a database query.",
                "An attacker can read, change or delete records in the database, including accounts and passwords.",
                "Customer data can leak or be lost",
                "Use parameterized queries, so visitor input is never part of the SQL text."),
    Explanation((_T.XSS.value,), "Page runs a visitor's script",
                "The page shows what a visitor sent without escaping it.",
                "An attacker can send someone a link that runs a script in their browser and acts as them on your site.",
                "Accounts can be misused and pages faked",
                "Escape the value where the template prints it, and add a Content-Security-Policy."),
    Explanation((_T.COMMAND_INJECTION.value, _T.RCE.value), "Visitors can run commands on the server",
                "Text from a visitor becomes part of a command the server runs.",
                "An attacker can run any command on the server, read its files and install software.",
                "Full control of the server",
                "Do not build a shell command from input. Call the program with a fixed list of arguments."),
    Explanation((_T.SSTI.value,), "Visitors can run code in a template",
                "Text from a visitor is used as the template itself, not as a value inside it.",
                "An attacker can run code on the server and read its settings and secrets.",
                "Full control of the server",
                "Keep the template fixed and pass the visitor's text to it as a variable."),
    Explanation((_T.SSRF.value,), "Server opens any address it is given",
                "The server fetches a URL that the visitor chooses.",
                "An attacker can make the server open internal pages and services that are not on the internet.",
                "Internal systems are exposed",
                "Allow only the hosts you need, and refuse addresses that point to your own network."),
    Explanation((_T.PATH_TRAVERSAL.value,), "Any file on the server can be read",
                "A file name from the visitor is used without checking where it points.",
                "An attacker can step out of the folder and read settings, passwords and source code.",
                "Secrets and source code can leak",
                "Pick files from a fixed list, or check that the final path is still inside the allowed folder."),

    # Access and sign-in
    Explanation(_ACCESS, "People can open each other's records",
                "The page returns a record by its number without checking who is asking.",
                "An attacker can change the number in the address and see other people's records.",
                "Private data of every user can leak",
                "Check on every request that the record belongs to the person who is signed in."),
    Explanation((_T.AUTH.value,), "A default password works",
                "An account still uses a well known username and password.",
                "An attacker tries these first and gets in without guessing.",
                "The account can be taken over",
                "Change the password now, and make people set their own on first use.", title=r"default (?:credential|password)"),
    Explanation((_T.AUTH.value, _T.DIR_BRUTE.value), "Admin page is reachable by anyone",
                "The admin page answers visitors who are not signed in.",
                "An attacker can see the page, look for functions without protection, or guess the password.",
                "Admin functions may be misused",
                "Ask for an admin login on the server side, and limit the page to your own network if you can.",
                title=r"admin"),
    Explanation((_T.AUTH.value,), "Weak passwords are accepted",
                "People can register with a short or common password.",
                "An attacker can get into accounts by trying a list of common passwords.",
                "User accounts can be taken over",
                "Require at least 12 characters and refuse passwords from a list of common ones.", title=r"weak password"),
    Explanation((_T.AUTH.value,), "Sign-in is not well protected",
                "The sign-in step accepts attempts it should refuse or slow down.",
                "An attacker can keep guessing passwords or reach pages that need an account.",
                "User accounts can be taken over",
                "Limit failed attempts per account and address, and check the session on every protected page."),
    Explanation((_T.JWT.value,), "Sign-in tokens can be misused",
                "The server does not check the signed token that identifies a user strictly enough.",
                "An attacker may be able to change or reuse a token and act as another user.",
                "User accounts can be taken over",
                "Accept one signing method only, use a long random key, and refuse expired tokens."),
    Explanation((_T.CSRF.value,), "Other websites can submit this form",
                "The form does not check that the request came from your own page.",
                "An attacker's page can send the form in the name of a visitor who is signed in to your site.",
                "Actions happen without the user's consent",
                "Add a CSRF token to the form and check it on the server. Set SameSite=Lax on the session cookie."),
    Explanation((_T.OPEN_REDIRECT.value,), "Your link can lead to another site",
                "The address in the link decides where visitors are sent, and it is not checked.",
                "An attacker can share a link that starts with your domain and ends on a fake login page.",
                "Your domain can be used for phishing",
                "Allow only paths on your own site, or pick the destination from a fixed list."),

    # API
    Explanation((_T.API_ABUSE.value,), "Restricted function is open to anyone",
                "The server runs this function without checking the caller's permission.",
                "An attacker who finds the address can use a function meant for staff or for testing.",
                "Internal functions can be misused",
                "Check the user's role on the server before running it. Remove debug addresses from production.",
                title=r"function[- ]level|authorization|unauthenticated"),
    Explanation((_T.API_ABUSE.value,), "Users can set protected fields",
                "The API saves every field it receives, including ones users should not control.",
                "An attacker can add a field such as role or isAdmin and give themselves more rights.",
                "Ordinary users can become administrators",
                "List the fields a user may set and ignore the rest.", title=r"mass assignment|privilege field"),
    Explanation((_T.API_ABUSE.value,), "No limit on requests",
                "The server answers as many requests as one visitor can send.",
                "An attacker can guess passwords, copy data in bulk or slow the service down.",
                "Accounts and uptime are at risk",
                "Limit requests per user and address, and answer 429 when the limit is passed.", title=r"rate.?limit"),
    Explanation((_T.API_ABUSE.value,), "API schema is public",
                "The GraphQL endpoint describes all its types and queries to anyone who asks.",
                "An attacker gets the full list of queries and fields to try.",
                "Attacks are easier to plan",
                "Turn introspection off in production.", title=r"graphql|introspection"),
    Explanation((_T.API_ABUSE.value,), "Response contains private data",
                "The API returns fields that the page does not need, such as emails or tokens.",
                "An attacker can read them straight from the response.",
                "Personal data can leak",
                "Return only the fields the page uses.", title=r"sensitive|excessive|data exposure|leak"),
    Explanation((_T.API_ABUSE.value,), "API accepts more than it should",
                "The API answers requests that a stricter one would refuse.",
                "An attacker can use it to collect data or reach functions you did not mean to offer.",
                "Data or functions may be exposed",
                "Check who is calling and what they may do on every API address."),
    Explanation((_T.CORS.value, _T.MISCONFIG.value), "Any website can read this response",
                "The response allows every website to read it, not only yours.",
                "That is fine for public data. For private data, another website could read it in a visitor's browser.",
                "Private responses may leak",
                "List the websites that may read the response instead of using a wildcard.", title=r"\bcors\b"),
    Explanation((_T.CORS.value,), "Another website can read this response",
                "The response lets a website you do not control read it.",
                "That website could read private data in the browser of a visitor who is signed in.",
                "Private responses may leak",
                "Allow only websites you trust, checked against a fixed list."),

    # Files
    Explanation((_T.SECRET_EXPOSURE.value,), "Secret file is public",
                "A file with passwords or keys can be downloaded by anyone.",
                "An attacker can use the secrets to reach your database and other services.",
                "Databases and services can be taken over",
                "Change every secret in the file now, then move it out of the web folder."),
    Explanation((_T.DIR_BRUTE.value, _T.MISCONFIG.value), "Folder contents are public",
                "The server shows a list of every file in this folder.",
                "An attacker can browse the folder and download files you did not mean to share.",
                "Private files can leak",
                "Turn off directory listing in the web server and move private files elsewhere.", title=r"directory listing"),
    Explanation((_T.DIR_BRUTE.value, _T.MISCONFIG.value), "Debug page is public",
                "A page meant for developers answers anyone.",
                "An attacker can learn how the app works inside, and which versions it runs.",
                "Internal details are exposed",
                "Turn the debug page off in production, or limit it to your own network.", title=r"debug|metrics|actuator|phpinfo"),
    Explanation((_T.DIR_BRUTE.value,), "API data is readable without login",
                "This API address returns its data to anyone.",
                "An attacker can copy everything it returns.",
                "Harmless if the data is meant to be public",
                "Decide whether the data is public. If it is not, ask for a login.", title=r"api data"),
    Explanation((_T.DIR_BRUTE.value,), "Internal file or page is public",
                "An address that is not linked anywhere still answers visitors.",
                "An attacker who guesses the address can open it and read what is there.",
                "Internal files can leak",
                "Remove the file from the web folder, or block the address in the web server."),

    # Response headers and server settings
    Explanation((_T.MISCONFIG.value, _T.SSL_TLS.value), "Browsers may connect without HTTPS",
                "The site does not tell browsers to always use HTTPS.",
                "On a shared network an attacker could keep a visitor on plain HTTP and read the traffic.",
                "Traffic can be read on shared networks",
                "Once the site runs on HTTPS, send Strict-Transport-Security: max-age=31536000.",
                title=r"strict-transport-security|\bhsts\b"),
    Explanation((_T.MISCONFIG.value, _T.XSS.value), "No limit on which scripts run",
                "The site does not tell browsers which scripts are allowed.",
                "If an attacker finds a way to add a script to a page, nothing stops the browser from running it.",
                "Other script flaws do more damage",
                "Send Content-Security-Policy: default-src 'self' and then add the sources you need.",
                title=r"content-security-policy|\bcsp\b"),
    Explanation((_T.MISCONFIG.value, _T.XSS.value), "Page can be hidden inside another site",
                "Other websites may show your page inside a frame.",
                "An attacker can place your page under a fake one, so visitors click your buttons without knowing.",
                "Visitors can be tricked into clicking",
                "Send X-Frame-Options: DENY, or SAMEORIGIN if you use frames yourself.", title=r"x-frame-options|clickjacking"),
    Explanation((_T.MISCONFIG.value, _T.XSS.value), "Browsers may guess file types",
                "Without the nosniff setting a browser can treat a file as a different type than you sent.",
                "An uploaded file could be run as a script instead of being shown as text or an image.",
                "Uploaded files are riskier",
                "Send X-Content-Type-Options: nosniff.", title=r"x-content-type-options"),
    Explanation((_T.MISCONFIG.value, _T.XSS.value), "Filter for old browsers is not set",
                "The X-XSS-Protection header only matters to old browsers. Current ones ignore it.",
                "Its absence gives an attacker nothing new in a current browser.",
                "Very small",
                "Add a Content-Security-Policy instead. It does this job in current browsers.", title=r"x-xss-protection"),
    Explanation((_T.MISCONFIG.value,), "Page addresses are shared with other sites",
                "When a visitor follows a link, the browser may tell the other site which page they came from.",
                "Private details in your page addresses, such as reset codes, could reach another site.",
                "Small privacy leak",
                "Send Referrer-Policy: strict-origin-when-cross-origin.", title=r"referrer-policy"),
    Explanation((_T.MISCONFIG.value,), "Browser features are not limited",
                "The site does not say whether pages may use the camera, microphone or location.",
                "A script added by an attacker could ask visitors for access in your site's name.",
                "Small, unless scripts can be injected",
                "Send Permissions-Policy: camera=(), microphone=(), geolocation=() and allow only what you use.",
                title=r"permissions-policy"),
    Explanation((_T.MISCONFIG.value, _T.INFO_DISCLOSURE.value), "Server software is visible",
                "A response header names the server software and often its version.",
                "An attacker can look up known flaws for that version.",
                "Attacks are easier to plan",
                "Hide the name and version, for example with server_tokens off in Nginx.",
                title=r"information disclosure|server header|x-powered-by|version"),
    Explanation((_T.MISCONFIG.value,), "Unused HTTP methods are allowed",
                "The server accepts methods such as PUT, DELETE or TRACE.",
                "If one of them works without a login, an attacker could change or delete content.",
                "Depends on what each method does",
                "Allow only the methods the app uses.", title=r"http method"),
    Explanation((_T.MISCONFIG.value,), "A server setting is too open",
                "The server is set up in a way that gives visitors more than they need.",
                "An attacker can use the extra access or information to prepare an attack.",
                "Depends on the setting",
                "Change the setting named in the title, then scan again."),
    Explanation((_T.INFO_DISCLOSURE.value,), "Internal details are visible",
                "The response shows details meant for developers, such as versions, paths or errors.",
                "An attacker can use them to choose an attack that fits your system.",
                "Attacks are easier to plan",
                "Show visitors a plain error page and keep the details in your logs."),
    Explanation((_T.SSL_TLS.value,), "Connection is not well encrypted",
                "The site allows old encryption, or no encryption at all.",
                "On a shared network an attacker could read or change what visitors send.",
                "Passwords can be read on the way",
                "Use HTTPS everywhere with TLS 1.2 or newer, and redirect HTTP to HTTPS."),
    Explanation((_T.PORT_SCAN.value,), "Network port is open",
                "A program on this machine accepts connections on this port.",
                "That is expected for the app itself. Any other open port is one more thing to attack.",
                "None if the port is meant to be open",
                "Close the port if you do not use it, or limit it to your own network."),
]

_HEADER_TITLE = re.compile(r"missing (?:security )?header", re.IGNORECASE)


def explain(vuln_type: Optional[str], title: str = "", description: str = "") -> Tuple[Explanation, bool]:
    """
    Explanation for a finding, and whether it is about this exact flaw rather than its type in general.

    The type decides first. Without a known type it is worked out from the title and description.
    """
    title = title or ""
    taxonomy = get_taxonomy(vuln_type) if vuln_type else None
    if taxonomy is None:
        taxonomy = infer_taxonomy_from_text(title) or infer_taxonomy_from_text(description or "")
    kind = taxonomy.vuln_type if taxonomy else None
    if _HEADER_TITLE.search(title):  # some scanners report a missing header under the attack it would stop
        kind = VulnType.MISCONFIG.value

    for entry in EXPLANATIONS:
        if entry.title and (not entry.types or kind in entry.types) and re.search(entry.title, title, re.IGNORECASE):
            return entry, True
    for entry in EXPLANATIONS:
        if not entry.title and kind in entry.types:
            return entry, False
    return GENERIC, False
