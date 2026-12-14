"""
Email_Alerts/email_alert.py

Central email service for the Autonomous Threat Hunting System.

Responsibilities
----------------
1. Send autonomous threat alert emails.
2. Send registration authorization OTP emails.
3. Resolve the correct recipient.
4. Apply severity-based alert filtering.
5. Send email through the Resend HTTPS API.
6. Return clear alert states:
       SENT
       FAILED
       SUPPRESSED
"""

from email.message import EmailMessage
from html import escape
from typing import Optional, Tuple

from flask import has_request_context
from flask_login import current_user

from config import Config


# ================================================================
# SEVERITY ORDER
# ================================================================

SEVERITY_ORDER = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


# ================================================================
# HELPER
# ================================================================

def _get_config(name, default=None):
    """
    Safely read a configuration value.
    """
    return getattr(Config, name, default)


def _as_bool(value, default=False):
    """
    Convert common environment/config values to boolean.
    """
    if value is None:
        return default

    if isinstance(value, bool):
        return value

    return str(value).strip().lower() in (
        "true",
        "1",
        "yes",
        "on",
    )


def _as_int(value, default):
    """
    Safely convert a value to integer.
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ================================================================
# RECIPIENT RESOLUTION
# ================================================================

def _resolve_recipient_email(
    recipient_email: Optional[str] = None,
) -> str:
    """
    Resolve the email recipient.

    Priority:

        1. Explicit recipient_email
        2. LIVE_ALERT_RECIPIENT_EMAIL
        3. Currently authenticated user's email
        4. ALERT_EMAIL_TO
    """

    # ------------------------------------------------------------
    # 1. Explicit recipient
    # ------------------------------------------------------------

    if recipient_email:
        value = str(recipient_email).strip()

        if value:
            return value

    # ------------------------------------------------------------
    # 2. Live/background recipient
    # ------------------------------------------------------------

    live_recipient = str(
        _get_config(
            "LIVE_ALERT_RECIPIENT_EMAIL",
            "",
        )
        or ""
    ).strip()

    if live_recipient:
        return live_recipient

    # ------------------------------------------------------------
    # 3. Logged-in user
    # ------------------------------------------------------------

    if has_request_context():
        try:
            if current_user.is_authenticated:

                user_email = getattr(
                    current_user,
                    "email",
                    None,
                )

                user_email = str(
                    user_email or ""
                ).strip()

                if user_email:
                    return user_email

        except Exception:
            pass

    # ------------------------------------------------------------
    # 4. Configured fallback
    # ------------------------------------------------------------

    configured_email = str(
        _get_config(
            "ALERT_EMAIL_TO",
            "",
        )
        or ""
    ).strip()

    return configured_email


# ================================================================
# ALERT POLICY
# ================================================================

def should_alert(severity: str) -> bool:
    """
    Return True if an email should be sent.

    Example:

        EMAIL_ALERT_MIN_SEVERITY=MEDIUM

        LOW       -> SUPPRESSED
        MEDIUM    -> SENT
        HIGH      -> SENT
        CRITICAL  -> SENT
    """

    # ------------------------------------------------------------
    # Global email switch
    # ------------------------------------------------------------

    enabled = _as_bool(
        _get_config(
            "EMAIL_ALERTS_ENABLED",
            False,
        ),
        False,
    )

    if not enabled:
        return False

    # ------------------------------------------------------------
    # Normalize severity
    # ------------------------------------------------------------

    severity = str(
        severity or "LOW"
    ).strip().upper()

    # ------------------------------------------------------------
    # Minimum severity
    # ------------------------------------------------------------

    minimum_severity = str(
        _get_config(
            "EMAIL_ALERT_MIN_SEVERITY",
            "MEDIUM",
        )
        or "MEDIUM"
    ).strip().upper()

    current_level = SEVERITY_ORDER.get(
        severity,
        0,
    )

    minimum_level = SEVERITY_ORDER.get(
        minimum_severity,
        SEVERITY_ORDER["MEDIUM"],
    )

    return current_level >= minimum_level


# ================================================================
# HTML VALUE HELPER
# ================================================================

def _safe_html(value, default=""):
    """
    Safely convert arbitrary values to HTML-safe text.
    """

    if value is None:
        value = default

    if isinstance(
        value,
        (list, tuple, set),
    ):
        value = ", ".join(
            str(item)
            for item in value
        )

    elif isinstance(
        value,
        dict,
    ):
        value = str(value)

    return escape(str(value))


# ================================================================
# BUILD THREAT HTML
# ================================================================

def _build_html_body(finding: dict) -> str:
    """
    Build the autonomous threat alert HTML email.
    """

    severity = _safe_html(
        finding.get(
            "severity",
            "UNKNOWN",
        ),
        "UNKNOWN",
    )

    title = _safe_html(
        finding.get(
            "title",
            "Threat Detected",
        ),
        "Threat Detected",
    )

    threat_type = _safe_html(
        finding.get(
            "threat_type",
            "Unknown",
        ),
        "Unknown",
    )

    source_ip = _safe_html(
        finding.get(
            "source_ip",
            "Unknown",
        ),
        "Unknown",
    )

    destination_ip = _safe_html(
        finding.get("dest_ip")
        or finding.get("dst_ip")
        or finding.get("destination_ip")
        or "Unknown",
        "Unknown",
    )

    confidence = _safe_html(
        finding.get(
            "confidence",
            "Unknown",
        ),
        "Unknown",
    )

    detection_source = _safe_html(
        finding.get(
            "detection_source",
            "Unknown",
        ),
        "Unknown",
    )

    mitre_techniques = _safe_html(
        finding.get("mitre_techniques")
        or finding.get("mitre")
        or "Not mapped",
        "Not mapped",
    )

    description = _safe_html(
        finding.get(
            "description",
            "No description available.",
        ),
        "No description available.",
    )

    llm_summary = _safe_html(
        finding.get(
            "llm_summary",
            "No AI analyst summary available.",
        ),
        "No AI analyst summary available.",
    )

    evidence = _safe_html(
        finding.get(
            "evidence",
            "",
        ),
        "",
    )

    recommendation = _safe_html(
        finding.get(
            "recommendation",
            "",
        ),
        "",
    )

    # ------------------------------------------------------------
    # Evidence block
    # ------------------------------------------------------------

    evidence_block = ""

    if evidence.strip():

        evidence_block = f"""
        <p>
            <strong>Evidence:</strong>
        </p>

        <div style="
            background:#f8fafc;
            border:1px solid #e2e8f0;
            border-radius:6px;
            padding:12px;
            white-space:pre-wrap;
            word-break:break-word;
        ">
            {evidence}
        </div>
        """

    # ------------------------------------------------------------
    # Recommendation block
    # ------------------------------------------------------------

    recommendation_block = ""

    if recommendation.strip():

        recommendation_block = f"""
        <p>
            <strong>Recommendation:</strong>
        </p>

        <p>
            {recommendation}
        </p>
        """

    # ------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------

    return f"""
<!DOCTYPE html>

<html>

<head>

    <meta charset="UTF-8">

    <title>
        Autonomous Threat Alert
    </title>

</head>

<body style="
    margin:0;
    padding:20px;
    background:#f8fafc;
    font-family:Arial,Helvetica,sans-serif;
    color:#0f172a;
">

    <div style="
        max-width:700px;
        margin:auto;
        background:#ffffff;
        border:1px solid #e2e8f0;
        border-radius:10px;
        padding:25px;
    ">

        <h2 style="
            color:#b91c1c;
            margin-top:0;
        ">
            🚨 Autonomous Threat Alert
        </h2>

        <h3>
            {title}
        </h3>

        <table
            cellpadding="8"
            cellspacing="0"
            width="100%"
            style="border-collapse:collapse;"
        >

            <tr>
                <td>
                    <strong>Severity</strong>
                </td>
                <td>
                    {severity}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>Threat Type</strong>
                </td>
                <td>
                    {threat_type}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>Source IP</strong>
                </td>
                <td>
                    {source_ip}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>Destination IP</strong>
                </td>
                <td>
                    {destination_ip}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>Confidence</strong>
                </td>
                <td>
                    {confidence}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>Detected By</strong>
                </td>
                <td>
                    {detection_source}
                </td>
            </tr>

            <tr>
                <td>
                    <strong>MITRE ATT&amp;CK</strong>
                </td>
                <td>
                    {mitre_techniques}
                </td>
            </tr>

        </table>

        <hr style="
            border:0;
            border-top:1px solid #e2e8f0;
            margin:25px 0;
        ">

        <p>
            <strong>Description:</strong>
        </p>

        <p>
            {description}
        </p>

        {evidence_block}

        <p>
            <strong>AI Analyst Summary:</strong>
        </p>

        <p>
            {llm_summary}
        </p>

        {recommendation_block}

        <hr style="
            border:0;
            border-top:1px solid #e2e8f0;
            margin:25px 0;
        ">

        <p style="
            font-size:12px;
            color:#64748b;
        ">
            This alert was generated automatically by the
            Autonomous Threat Hunting System.
        </p>

    </div>

</body>

</html>
"""


# ================================================================
# CREATE THREAT MESSAGE
# ================================================================

def _create_message(
    finding: dict,
    sender_email: str,
    recipient_email: str,
) -> EmailMessage:
    """
    Create HTML threat email.
    """

    severity = str(
        finding.get(
            "severity",
            "UNKNOWN",
        )
    ).strip().upper()

    title = str(
        finding.get(
            "title",
            "Threat Detected",
        )
    ).strip()

    if not title:
        title = "Threat Detected"

    message = EmailMessage()

    message["Subject"] = (
        f"[{severity}] {title}"
    )

    message["From"] = sender_email
    message["To"] = recipient_email

    html_body = _build_html_body(
        finding
    )

    message.set_content(
        "Autonomous Threat Alert. "
        "Please view this email in an HTML-capable email client."
    )

    message.add_alternative(
        html_body,
        subtype="html",
    )

    return message


# ================================================================
# GENERIC EMAIL
# ================================================================

def send_email(
    subject: str,
    body: str,
    to_email: Optional[str] = None,
    attachment_path: Optional[str] = None,
) -> bool:
    """Send a generic email through the Resend HTTPS API."""
    import base64
    import json
    import os
    import urllib.error
    import urllib.request

    enabled = _as_bool(_get_config("EMAIL_ALERTS_ENABLED", True), True)
    if not enabled:
        print("Email alerts are disabled.")
        return False

    api_key = os.getenv("RESEND_API_KEY", "").strip()
    if not api_key:
        print("RESEND_API_KEY is missing; email was not sent.")
        return False

    receiver = _resolve_recipient_email(to_email)
    if not receiver:
        print("Receiver email is missing.")
        return False

    sender = (
        os.getenv("RESEND_FROM_EMAIL", "").strip()
        or str(_get_config("RESEND_FROM_EMAIL", "") or "").strip()
        or "onboarding@resend.dev"
    )

    payload = {
        "from": sender,
        "to": [receiver],
        "subject": str(subject),
        "text": str(body),
    }

    if attachment_path:
        import os.path
        if os.path.exists(attachment_path):
            try:
                with open(attachment_path, "rb") as file:
                    file_data = base64.b64encode(file.read()).decode("ascii")
                payload["attachments"] = [{
                    "filename": os.path.basename(attachment_path),
                    "content": file_data,
                }]
            except Exception as exc:
                print(f"Attachment error: {exc}")
                return False

    request = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Autonomous-Threat-Hunting-System/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response_body = response.read().decode("utf-8", errors="replace")
            if 200 <= response.status < 300:
                print(f"Email successfully accepted by Resend for {receiver}.")
                return True
            print(f"Resend email request failed ({response.status}): {response_body}")
            return False
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        print(f"Resend API rejected the email ({exc.code}): {details}")
        return False
    except Exception as exc:
        print(f"Resend email request failed: {exc}")
        return False


# ================================================================
# REGISTRATION OTP
# ================================================================

def send_registration_otp(
    user_email: str,
    otp: str,
) -> bool:
    """
    Send registration authorization OTP through the Brevo HTTPS API.

    Required environment variables:
        BREVO_API_KEY
        BREVO_FROM_EMAIL

    Optional environment variable:
        BREVO_FROM_NAME
    """
    import json
    import os
    import urllib.error
    import urllib.request

    enabled = _as_bool(_get_config("EMAIL_ALERTS_ENABLED", True), True)
    if not enabled:
        print("Registration OTP email sending is disabled.")
        return False

    api_key = os.getenv("BREVO_API_KEY", "").strip()
    sender_email = (
        os.getenv("BREVO_FROM_EMAIL", "").strip()
        or str(_get_config("BREVO_FROM_EMAIL", "") or "").strip()
    )
    sender_name = (
        os.getenv("BREVO_FROM_NAME", "").strip()
        or str(_get_config("BREVO_FROM_NAME", "") or "").strip()
        or "Autonomous Threat Hunting System"
    )

    receiver = str(user_email or "").strip()
    if not receiver:
        print("Registration OTP email failed: recipient email is missing.")
        return False

    if not api_key:
        print("Registration OTP email failed: BREVO_API_KEY is missing.")
        return False

    if not sender_email:
        print("Registration OTP email failed: BREVO_FROM_EMAIL is missing.")
        return False

    subject = "Registration Authorization OTP"
    body = f"""Hello,

Your registration request has been authorized
by the administrator.

Admin Details:
Admin Name: System Administrator

Your Registration OTP:

{otp}

This OTP is valid for 10 minutes.

Use this OTP to complete your registration.

Regards,
Autonomous Threat Hunting System
"""

    payload = {
        "sender": {
            "name": sender_name,
            "email": sender_email,
        },
        "to": [{"email": receiver}],
        "subject": subject,
        "textContent": body,
    }

    request = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Autonomous-Threat-Hunting-System/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            response_body = response.read().decode("utf-8", errors="replace")
            if 200 <= response.status < 300:
                print(f"Registration OTP email accepted by Brevo for {receiver}.")
                return True
            print(f"Brevo OTP request failed ({response.status}): {response_body}")
            return False
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        print(f"Brevo OTP API rejected the email ({exc.code}): {details}")
        return False
    except Exception as exc:
        print(f"Brevo OTP request failed: {type(exc).__name__}: {exc}")
        return False


# ================================================================
# AUTONOMOUS THREAT ALERT
# ================================================================

def send_threat_alert_email(
    finding: dict,
    recipient_email: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """Send a severity-filtered threat alert through the Resend HTTPS API."""
    import json
    import os
    import urllib.error
    import urllib.request

    if not isinstance(finding, dict):
        return ("FAILED", "Invalid threat finding supplied to email alert system.")

    severity = str(finding.get("severity", "LOW") or "LOW").strip().upper()
    if not should_alert(severity):
        if not _as_bool(_get_config("EMAIL_ALERTS_ENABLED", False), False):
            return ("SUPPRESSED", "Email alerts are disabled in configuration.")
        minimum = str(_get_config("EMAIL_ALERT_MIN_SEVERITY", "MEDIUM") or "MEDIUM").strip().upper()
        return (
            "SUPPRESSED",
            f"Threat severity '{severity}' is below the configured email threshold '{minimum}'.",
        )

    receiver = _resolve_recipient_email(recipient_email)
    if not receiver:
        return ("FAILED", "No recipient email is configured.")

    api_key = os.getenv("RESEND_API_KEY", "").strip()
    if not api_key:
        return ("FAILED", "RESEND_API_KEY is missing; configure it in the hosting environment.")

    sender = (
        os.getenv("RESEND_FROM_EMAIL", "").strip()
        or str(_get_config("RESEND_FROM_EMAIL", "") or "").strip()
        or "onboarding@resend.dev"
    )

    try:
        title = str(finding.get("title") or "Threat Detected").strip()
        message = {
            "from": sender,
            "to": [receiver],
            "subject": f"[{severity}] {title}",
            "text": (
                "Autonomous Threat Alert\\n"
                f"Severity: {severity}\\n"
                f"Threat Type: {finding.get('threat_type', 'Unknown')}\\n"
                f"Description: {finding.get('description', 'No description available.')}"
            ),
            "html": _build_html_body(finding),
        }
        request = urllib.request.Request(
            "https://api.resend.com/emails",
            data=json.dumps(message).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Autonomous-Threat-Hunting-System/1.0",
            },
            method="POST",
        )
        print("================================================")
        print("AUTONOMOUS THREAT EMAIL")
        print(f"Severity   : {severity}")
        print(f"Recipient  : {receiver}")
        print("Provider   : Resend HTTPS API")
        print("================================================")
        with urllib.request.urlopen(request, timeout=30) as response:
            response_body = response.read().decode("utf-8", errors="replace")
            if 200 <= response.status < 300:
                print(f"Threat alert successfully accepted by Resend for {receiver}.")
                return ("SENT", None)
            return ("FAILED", f"Resend API returned HTTP {response.status}: {response_body}")
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        return ("FAILED", f"Resend API rejected the email ({exc.code}): {details}")
    except Exception as exc:
        return ("FAILED", f"Resend email request failed: {exc}")


# ================================================================
# BACKWARD-COMPATIBILITY OBJECT
# ================================================================

class EmailAlert:
    """
    Compatibility class.

    Existing code can continue doing:

        email_alert = EmailAlert()

        email_alert.send_email(...)

        email_alert.send_registration_otp(...)

    while the actual SMTP implementation remains centralized.
    """

    def __init__(self):
        pass

    def send_email(
        self,
        subject,
        body,
        to_email=None,
        attachment_path=None,
    ):
        return send_email(
            subject=subject,
            body=body,
            to_email=to_email,
            attachment_path=attachment_path,
        )

    def send_registration_otp(
        self,
        user_email,
        otp,
    ):
        return send_registration_otp(
            user_email=user_email,
            otp=otp,
        )

    def send_threat_alert_email(
        self,
        finding,
        recipient_email=None,
    ):
        return send_threat_alert_email(
            finding=finding,
            recipient_email=recipient_email,
        )


# ================================================================
# GLOBAL EMAIL SERVICE
# ================================================================

email_alert = EmailAlert()


# ================================================================
# MODULE-LEVEL COMPATIBILITY FUNCTIONS
# ================================================================

def send_email_compat(
    subject,
    body,
    to_email=None,
    attachment_path=None,
):
    """
    Compatibility alias.
    """
    return send_email(
        subject=subject,
        body=body,
        to_email=to_email,
        attachment_path=attachment_path,
    )