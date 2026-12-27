"""Check pasted messages for verification-code, job-scam, and payment signals."""

import re
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit

SHARING_WARNING = re.compile(
    r"\b(?:never|not|do\s+not|don['’]t)\s+"
    r"(?:please\s+)?"
    r"(?:(?:ask|request)\s+(?:you|anyone)\s+to\s+)?"
    r"(?:reply|send|share|provide|text|tell|give)\b",
    re.IGNORECASE,
)

CODE_REQUEST = re.compile(
    r"\b(?:reply|send|share|provide|text|"
    r"tell\s+(?:me|us)|give\s+(?:me|us))\b"
    r"[^.!?\n]{0,80}"
    r"\b(?:verification\s+code|security\s+code|"
    r"one[- ]time\s+(?:code|password|passcode)|"
    r"OTP|authentication\s+code|"
    r"(?:2FA|MFA)\s+code|"
    r"(?:two|multi)[- ]factor\s+authentication\s+code)\b",
    re.IGNORECASE,
)


_OUTGOING_CODE_NOTICE = re.compile(
    r"\b(?:we|I|our\s+system)\s+"
    r"(?:(?:will|can|shall|may|would)\s+)?"
    r"(?:send|share|provide|text)\s+"
    r"(?:you|the\s+recipient)\b",
    re.IGNORECASE,
)


def _has_code_request(message):
    """Identify disclosure requests after masking non-request cues."""
    requests = SHARING_WARNING.sub(".", message)
    requests = _OUTGOING_CODE_NOTICE.sub(".", requests)
    return bool(CODE_REQUEST.search(requests))

JOB_CONTEXT = re.compile(
    r"\b(?:job|position|role|opening|employment|hiring|recruiter|"
    r"staffing|job duties|work)\b",
    re.IGNORECASE,
)

VAGUE_DUTIES = re.compile(
    r"\b(?:optim(?:ize|izing) (?:the )?(?:marketplace )?listings?|"
    r"marketplace listings?(?: optimization| optimiz(?:e|ing))?|"
    r"optimiz(?:e|ing) (?:the )?(?:online )?listings?|"
    r"marketplace sellers? with listing optimization|listing optimization|"
    r"remote part[- ]time (?:work|job|position)|"
    r"simple tasks?|easy tasks?|basic tasks?|duties? (?:will be )?(?:explained|shared|provided) later|"
    r"details? (?:will be )?(?:explained|shared|provided) later|"
    r"job duties? (?:will be )?(?:explained|shared|provided) later)\b",
    re.IGNORECASE,
)

PAY = re.compile(
    r"\$\s*([\d,]+)(?:\s*(?:[-–]|to)\s*\$?\s*([\d,]+))?\s*"
    r"(?:in\s+|per\s+|a\s+)?(day|daily|month|monthly)\b"
    r"(?:\s+(?:earnings|(?:base\s+)?salary))?",
    re.IGNORECASE,
)
HOURS_PER_WEEK = re.compile(
    r"\b(\d+)\s*(?:[-–]|to)?\s*(\d+)?\s*hours?\s+(?:per|a)\s+week\b",
    re.IGNORECASE,
)
DAYS_PER_WEEK = re.compile(
    r"\b(\d+)\s*(?:[-–]|to)?\s*(\d+)?\s+days?\s+(?:per|a)\s+week\b",
    re.IGNORECASE,
)
MINUTES_PER_DAY = re.compile(
    r"\b(\d+)\s*(?:[-–]|to)?\s*(\d+)?\s*minutes?\s+(?:per|a)\s+day\b",
    re.IGNORECASE,
)

WRITTEN_WEEKLY_DAYS = ("one", "two", "three", "four", "five", "six", "seven")
WEEKLY_DAY_SCHEDULE = re.compile(
    r"\b(" + "|".join(WRITTEN_WEEKLY_DAYS) + r")[ -]days?\s+weekly\s+schedule\b",
    re.IGNORECASE,
)
DAILY_WORKING_MINUTES = re.compile(
    r"\bdaily\s+working\s+period\s+of\s+"
    r"(\d+)\s*(?:[-–]|to)?\s*(\d+)?\s*minutes?\b",
    re.IGNORECASE,
)

CONTACT_PUSH = re.compile(
    r"\b(?:link|text(?:ing)?|whats?app|telegram|signal|another channel)\b"
    r"[^.!?\n]{0,100}\b(?:text|texting|message|contact|continue|start|move|switch)\b"
    r"|\b(?:start texting|text me|message me|contact me|move to|switch to)\b",
    re.IGNORECASE,
)
SENSITIVE_INFO = re.compile(
    r"\b(?:social security(?: number)?(?: eligibility)?|SSN|bank (?:account|details)|"
    r"identity (?:documents?|information)|passport|driver['’]?s license|"
    r"personal information|eligibility)\b",
    re.IGNORECASE,
)
SPECIFIC_ROLE = re.compile(
    r"\b(?:IT Support Technician|Support Technician|Software Engineer|"
    r"Accountant|Registered Nurse|Project Manager|Data Analyst|"
    r"Customer Support Specialist)\b",
    re.IGNORECASE,
)
JOB_ID = re.compile(r"\bjob\s*(?:id|#|number)\s*[:#-]?\s*[A-Z0-9-]+\b", re.IGNORECASE)
HOURLY_PAY = re.compile(r"\$\s*[\d,]+\s*(?:[-–]\s*\$?\s*[\d,]+\s*)?(?:/\s*hour|per\s+hour|hourly)\b", re.IGNORECASE)

PAYMENT_MENTION = re.compile(
    r"\b(?:payment|transaction|charge|purchase|pre[- ]?authori[sz]ation|"
    r"card activity|card transaction)\b",
    re.IGNORECASE,
)
PAYMENT_STATUS = re.compile(
    r"\b(?:unauthori[sz]ed|wasn['’]?t you|was not you|not made by you|"
    r"unrecogni[sz]ed|fraudulent|unfamiliar|"
    r"blocked|intercepted|on hold|held|hold|frozen|pending)\b",
    re.IGNORECASE,
)
CALLBACK_LABEL = re.compile(
    r"\b(?:customer service|customer support|fraud (?:department|team)|"
    r"security (?:team|department)|support)\s+(?:line|number|desk|at)\b",
    re.IGNORECASE,
)
PHONE_NUMBER = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?"
    r"(?:\(?\d{2,4}\)?[\s.-]?)?"
    r"\d{3,4}[\s.-]?\d{3,4}(?!\w)"
)
PHONE_PLACEHOLDER = re.compile(
    r"\[(?:phone|number)(?:\s+(?:removed|redacted|omitted))?\]",
    re.IGNORECASE,
)

CALL_INTENT = re.compile(
    r"\b(?:call|phone|dial|ring)\b[^!?\n]{0,140}"
    r"\b(?:verif(?:y|ication)|confirm|cancel|stop|freeze|block|"
    r"remove|release|lift|clear|hold|dispute|refund)\b|"
    r"\bcontact\b[^!?\n]{0,140}\b(?:dispute|refund)\b|"
    r"\bcontact\s+us\s+at\s+(?:" + PHONE_NUMBER.pattern + "|"
    + PHONE_PLACEHOLDER.pattern + ")",
    re.IGNORECASE,
)
ACCOUNT_COMPROMISE = re.compile(
    r"\b(?:compromis(?:ed|e)|hack(?:ed)?|breach(?:ed)?)\b[^.!?\n]{0,60}"
    r"\b(?:account|profile)\b|\b(?:account|profile)\b[^.!?\n]{0,60}"
    r"\b(?:compromis(?:ed|e)|hack(?:ed)?|breach(?:ed)?)\b",
    re.IGNORECASE,
)
ACCOUNT_LOCKED = re.compile(
    r"\b(?:lock(?:ed)?|suspend(?:ed)?|disable(?:d)?)\b[^.!?\n]{0,60}"
    r"\b(?:account|profile)\b|\b(?:account|profile)\b[^.!?\n]{0,60}"
    r"\b(?:lock(?:ed)?|suspend(?:ed)?|disable(?:d)?)\b",
    re.IGNORECASE,
)
UNEXPECTED_ACCOUNT_ACTIVITY = re.compile(
    r"\b(?:new|unfamiliar|unrecognized|unknown|unexpected(?:ly)?|suspicious|unusual|"
    r"unauthorized|unauthorised)\b[^.!?\n]{0,70}"
    r"\b(?:sign[ -]?in|login|access(?:ed)?|device|session)\b|"
    r"\b(?:sign[ -]?in|login|access(?:ed)?|device|session)\b[^.!?\n]{0,70}"
    r"\b(?:unfamiliar|unrecognized|unknown|unexpected(?:ly)?|suspicious|unusual|"
    r"unauthorized|unauthorised)\b|"
    r"\b(?:someone|another person)\s+(?:accessed|signed in to|logged in to)\b",
    re.IGNORECASE,
)
ACCOUNT_SIGNIN_LINK_ACTION = re.compile(
    r"\b(?:sign[ -]?in|log[ -]?in|login)\b[^.!?\n]{0,60}"
    r"\b(?:through|using|via|with)\b[^.!?\n]{0,40}\b(?:link|website|page)\b|"
    r"\b(?:click|tap|use|follow)\b[^.!?\n]{0,40}\blink\b[^.!?\n]{0,40}"
    r"\b(?:sign[ -]?in|log[ -]?in|login)\b",
    re.IGNORECASE,
)
SUSPICIOUS_ACCOUNT_ACTIVITY = re.compile(
    r"\b(?:suspicious|unusual|unexpected)\b[^.!?\n]{0,50}"
    r"\b(?:activity|behavior|behaviour|events?)\b|"
    r"\b(?:activity|behavior|behaviour|events?)\b[^.!?\n]{0,50}"
    r"\b(?:suspicious|unusual|unexpected)\b",
    re.IGNORECASE,
)
ACCOUNT_LINK = re.compile(
    r"\b(?:https?://|www\.)[^\s<>]+|"
    r"\b(?:this|the|a|provided|following)\s+link\b|"
    r"\blink\s+(?:below|above|here)\b|"
    r"\b(?:click|tap|open|use|visit|follow)\s+(?:on\s+)?"
    r"(?:this|the|provided|following)\s+link\b|"
    r"\bclick\s+here\b|\[link(?:\s+(?:removed|redacted|omitted))?\]",
    re.IGNORECASE,
)
ACCOUNT_ACTION = re.compile(
    r"\b(?:reset|change|update)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:account\s+)?password\b|"
    r"\bpassword\b[^.!?\n]{0,60}\b(?:reset|change|update)\b|"
    r"\b(?:sign[ -]?in|log[ -]?in|login)\b|"
    r"\b(?:verify|confirm)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:identity|account|details|security)\b|"
    r"\b(?:secure|unlock|restore|reactivate)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:account|profile|access)\b",
    re.IGNORECASE,
)
ACCOUNT_CONTEXT = re.compile(
    r"\b(?:account|profile|password|sign[ -]?in|login|device|security|"
    r"identity|recent activity)\b",
    re.IGNORECASE,
)
NO_ACCOUNT_LINK = (
    "No suspicious account-reset link detected. This check can’t verify the sender or the account activity."
)


def _has_supplied_number(message):
    if PHONE_PLACEHOLDER.search(message):
        return True
    return any(7 <= sum(character.isdigit() for character in match.group(0)) <= 15
               for match in PHONE_NUMBER.finditer(message))


def _payment_callback_flag(message):
    claimed_payment = bool(
        PAYMENT_MENTION.search(message)
        and PAYMENT_STATUS.search(message)
    )

    if not claimed_payment:
        return None

    clauses = re.split(
        r"[.!?](?=\s|$)|;|\n", message
    )

    callback = None
    actions = []
    labeled_only = False

    for clause in clauses:
        if not _has_supplied_number(clause):
            continue

        unrelated = re.search(
            r"\b(?:another issue|different issue|for a different purchase|"
            r"unrelated (?:issue|questions?|matter))\b",
            clause,
            re.IGNORECASE,
        )

        if unrelated:
            continue

        for match in CALL_INTENT.finditer(clause):
            prefix = clause[:match.start()]

            negated = re.search(
                r"\b(?:do\s+not|don['’]t|never|avoid|"
                r"not\s+to)\s+(?:please\s+)?$",
                prefix,
                re.IGNORECASE,
            )

            if negated:
                continue

            if not _has_supplied_number(match.group(0)):
                continue

            callback = clause[match.start():].strip()
            break

        if callback:
            break

        label = CALLBACK_LABEL.search(clause)

        if label and _has_supplied_number(
            clause[label.end():]
        ) and not re.search(
            r"\b(?:call|phone|dial|ring)\b",
            PHONE_PLACEHOLDER.sub("", clause),
            re.IGNORECASE,
        ):
            callback = clause
            labeled_only = True
            break

    if callback is None:
        return None

    if not labeled_only:
        action_patterns = (
            (
                r"\b(?:verify|confirm)\b[^.!?;]{0,30}"
                r"\bidentity\b",
                "verify your identity"
            ),
            (r"\bcancel\b", "cancel the payment"),
            (r"\bfreeze\b", "freeze the transaction"),
            (r"\bremove\b", "remove the hold"),
            (r"\brelease\b", "release the hold"),
            (r"\blift\b", "lift the hold"),
            (r"\bstop\b", "stop the payment"),
            (r"\bblock\b", "block the payment"),
            (r"\bdispute\b", "dispute the transaction"),
            (r"\brefund\b", "request a refund"),
        )

        for pattern, wording in action_patterns:
            if re.search(
                pattern, callback, re.IGNORECASE
            ):
                actions.append(wording)

    if labeled_only:
        detail = (
            "provides a labeled support number that could "
            "prompt you to call a supplied number."
        )
    elif actions:
        detail = (
            "directs you to call a supplied number to "
            + " and ".join(actions) + "."
        )
    else:
        detail = (
            "directs you to call a supplied number "
            "in connection with the payment alert."
        )

    return (
        "Likely payment impersonation scam: the message "
        "claims a payment or charge has a suspicious status "
        "and " + detail +
        " That unexpected callback route is suspicious "
        "because it can connect you to an impersonator. "
        "Check through the official app or a number "
        "you already trust."
    )


def _account_reset_flag(message):
    compromised_match = ACCOUNT_COMPROMISE.search(message)
    locked_match = ACCOUNT_LOCKED.search(message)
    new_device_signin = re.search(
        r"\b(?:a\s+)?new\s+device\s+(?:signed\s+in|logged\s+in)\b",
        message, re.IGNORECASE,
    )
    unfamiliar_signin = re.search(
        r"\b(?:unfamiliar\s+sign[ -]?in|"
        r"sign[ -]?in\s+from\s+an?\s+unfamiliar\s+device)\b",
        message, re.IGNORECASE,
    )
    unexpected_match = (
        new_device_signin
        or unfamiliar_signin
        or UNEXPECTED_ACCOUNT_ACTIVITY.search(message)
    )
    suspicious_activity_match = SUSPICIOUS_ACCOUNT_ACTIVITY.search(message)
    compromised = bool(compromised_match)
    locked = bool(locked_match)
    unexpected = bool(unexpected_match)
    activity = bool(suspicious_activity_match)
    supplied_link = bool(ACCOUNT_LINK.search(message))
    sentences = re.split(r"(?<=[.!?])\s+|\n", message)
    action_sentences = [
        sentence for sentence in sentences
        if ACCOUNT_ACTION.search(sentence) and ACCOUNT_LINK.search(sentence)
    ]
    directed_action = bool(action_sentences)
    if not (supplied_link and directed_action and (compromised or locked or unexpected or activity)):
        return None

    claims = []
    claim_spans = []
    if compromised_match:
        claims.append("your account was compromised")
        claim_spans.append(_evidence_span(message, compromised_match, "sender_claim"))
    if locked_match:
        claims.append("your account was locked or restricted")
        claim_spans.append(_evidence_span(message, locked_match, "sender_claim"))
    if suspicious_activity_match:
        activity_text = suspicious_activity_match.group(0)
        claims.append("there was reported “" + _stl008_escape_evidence(activity_text) + "”")
        claim_spans.append(_evidence_span(message, suspicious_activity_match, "sender_claim"))
    if unexpected_match:
        if new_device_signin:
            claims.append("a new device signed in")
        elif unfamiliar_signin:
            if "device" in unfamiliar_signin.group(0).lower():
                claims.append("there was an unfamiliar sign-in from a device")
            else:
                claims.append("there was an unfamiliar sign-in")
        else:
            event_text = unexpected_match.group(0)
            claims.append("there was account activity described as “" + _stl008_escape_evidence(event_text) + "”")
        claim_spans.append(_evidence_span(message, unexpected_match, "sender_claim"))
    claim = " and ".join(claims)

    action_ranges = []
    cursor = 0
    for sentence in sentences:
        start = message.find(sentence, cursor)
        end = start + len(sentence)
        cursor = end
        if ACCOUNT_ACTION.search(sentence) and ACCOUNT_LINK.search(sentence):
            action_ranges.append((start, end))

    def linked_action(pattern):
        for start, end in action_ranges:
            match = pattern.search(message, start, end)
            if match:
                return match
        return None
    requested = []
    requested_spans = []
    password_action = linked_action(re.compile(
        r"\b(?:reset|change|update)\b[^.!?\n]{0,60}\b(?:your\s+)?(?:account\s+)?password\b|"
        r"\bpassword\b[^.!?\n]{0,60}\b(?:reset|change|update)\b",
        re.IGNORECASE,
    ))
    if password_action:
        requested.append("reset or change your password")
        requested_spans.append(_evidence_span(message, password_action, "requested_action"))
    signin_action = linked_action(ACCOUNT_SIGNIN_LINK_ACTION)
    if signin_action:
        requested.append("sign in")
        requested_spans.append(_evidence_span(message, signin_action, "requested_action"))
    identity_action = linked_action(re.compile(
        r"\b(?:verify|confirm)\b[^.!?\n]{0,60}\b(?:identity|account|details|security)\b",
        re.IGNORECASE,
    ))
    if identity_action:
        requested.append("verify your identity")
        requested_spans.append(_evidence_span(message, identity_action, "requested_action"))
    if not requested:
        requested.append("secure or restore your account")

    ledger = EvidenceLedger(
        observed_text=tuple(span for span in (compromised_match and _evidence_span(message, compromised_match, "observed_text"),
                                                locked_match and _evidence_span(message, locked_match, "observed_text"),
                                                suspicious_activity_match and _evidence_span(message, suspicious_activity_match, "observed_text"),
                                                unexpected_match and _evidence_span(message, unexpected_match, "observed_text")) if span),
        sender_claims=tuple(span for span in claim_spans if span),
        requested_actions=tuple(span for span in requested_spans if span),
        analytical_conclusions=("account-reset phishing warning",),
        verification_limits=("account activity and compromise are unverified",),
    )
    if requested == ["sign in", "verify your identity"]:
        request = "sign in through a supplied link to verify your identity"
    else:
        request = " and ".join(requested) + " through a supplied link"
    return (
        "Likely account-reset phishing: the message claims " + claim +
        " and asks you to " + request + ". "
        "Open the official app or go to your account settings directly instead. "
        "This does not verify that the account was accessed or compromised."
    )


def _pay_signals(message):
    daily = []
    monthly = []
    daily_amounts = []
    monthly_amounts = []
    for match in PAY.finditer(message):
        amount = int((match.group(2) or match.group(1)).replace(",", ""))
        if match.group(3).lower() in ("day", "daily"):
            daily.append(match.group(0))
            daily_amounts.append(amount)
        else:
            monthly.append(match.group(0))
            monthly_amounts.append(amount)

    hours_evidence = []
    limited_hours = False
    weekly_hours = HOURS_PER_WEEK.search(message)
    if weekly_hours:
        upper_hours = int(weekly_hours.group(2) or weekly_hours.group(1))
        limited_hours = upper_hours <= 10
        hours_evidence.append(weekly_hours.group(0))

    days = DAYS_PER_WEEK.search(message)
    written_days = WEEKLY_DAY_SCHEDULE.search(message) if not days else None
    minutes = MINUTES_PER_DAY.search(message) or DAILY_WORKING_MINUTES.search(message)
    if (days or written_days) and minutes:
        if days:
            upper_days = int(days.group(2) or days.group(1))
        else:
            upper_days = WRITTEN_WEEKLY_DAYS.index(written_days.group(1).lower()) + 1
        upper_minutes = int(minutes.group(2) or minutes.group(1))
        limited_hours = limited_hours or upper_days * upper_minutes / 60 <= 10
        hours_evidence.extend(((days or written_days).group(0), minutes.group(0)))

    implausible = any(amount >= 1000 for amount in daily_amounts)
    implausible = implausible or (
        limited_hours
        and any(amount >= 250 for amount in daily_amounts)
        and any(amount >= 5000 for amount in monthly_amounts)
    )
    return implausible, daily, monthly, hours_evidence, limited_hours


def _sentence_containing(message, position):
    start = max(message.rfind(mark, 0, position) for mark in (".", "!", "?", "\n")) + 1
    ends = [message.find(mark, position) for mark in (".", "!", "?", "\n")]
    ends = [end for end in ends if end >= 0]
    end = min(ends) + 1 if ends else len(message)
    return message[start:end].strip().rstrip(".!?")


# Investment and crypto checks deliberately require an actionable, contextual
# pattern; asset names, trading jargon, and low-friction claims are not enough.
INVESTMENT_CONTEXT = re.compile(
    r"\b(?:invest(?:ment|ing)?|trading?|trader|crypto(?:currency)?|bitcoin|"
    r"ethereum|forex|stock signals?|profits?|withdrawal)\b",
    re.IGNORECASE,
)
INVESTMENT_PROFIT_PROMISE = re.compile(
    r"\b\d{2,4}(?:\s*[-–to]+\s*\d{2,4})?\s*%\s*(?:profits?|returns?)\b|"
    r"\b(?:guaranteed|lock in|secure|earn|make|deliver)\b[^.!?\n]{0,50}"
    r"\b(?:profit|returns?|gains?)\b|"
    r"\b(?:double|triple)\s+(?:your\s+)?(?:money|investment|funds)\b",
    re.IGNORECASE,
)
INVESTMENT_UPFRONT_FEE = re.compile(
    r"(?:\$\s*[\d,]+\s*(?:prepayment|upfront fee|entry fee|deposit fee)|"
    r"\b(?:prepayment|upfront fee|entry fee|advance fee)\b[^.!?\n]{0,50}"
    r"\$\s*[\d,]+|"
    r"\b(?:pay|payment|fee)\b[^.!?\n]{0,40}\b(?:before|upfront|in advance)\b)",
    re.IGNORECASE,
)
INVESTMENT_URGENCY = re.compile(
    r"\b(?:spots? (?:are )?filling fast|limited spots?|act now|last chance|"
    r"only today|hurry|offer expires|register immediately)\b",
    re.IGNORECASE,
)
INVESTMENT_DEPOSIT_REQUEST = re.compile(
    r"\b(?:deposit|transfer|send)\b[^.!?\n]{0,70}"
    r"\b(?:funds|money|crypto|bitcoin|account|wallet|capital|\$[\d,]+)\b|"
    r"\bdeposit\s+\$\s*[\d,]+",
    re.IGNORECASE,
)
WITHDRAWAL_RELEASE_PAYMENT = re.compile(
    r"\b(?:withdrawal|withdraw|withdrawals)\b[^.!?\n]{0,100}"
    r"\b(?:release|unlock|process|withdraw)\b|"
    r"\b(?:release|unlock|process)\b[^.!?\n]{0,100}"
    r"\b(?:withdrawal|withdraw|funds)\b",
    re.IGNORECASE,
)
SEPARATE_PAYMENT = re.compile(
    r"\b(?:separate|additional|upfront|tax|clearance|release)\b[^.!?\n]{0,60}"
    r"\b(?:payment|fee|tax|charge)\b|"
    r"\b(?:payment|fee|tax|charge)\b[^.!?\n]{0,60}"
    r"\b(?:separate|additional|before we release|before releasing)\b|"
    r"\b(?:send|pay|transfer)\b[^.!?\n]{0,60}"
    r"\b(?:payment|fee|tax)\b",
    re.IGNORECASE,
)
INVESTMENT_WITHDRAWAL_CONTEXT = re.compile(
    r"\b(?:trading\s+profits?|investment|withdrawal|withdraw)\b",
    re.IGNORECASE,
)
TRADING_PROMOTION = re.compile(
    r"\b(?:trade with me|trading signal|premium trading signal|register and trade|"
    r"investment opportunity|crypto signal|personal trading support)\b",
    re.IGNORECASE,
)
REGISTRATION_LINK = re.compile(
    r"\b(?:register|registration|sign up)\b[^.!?\n]{0,100}"
    r"(?:\blink\b|https?://|www\.)|"
    r"(?:\blink\b|https?://|www\.)[^.!?\n]{0,100}"
    r"\b(?:register|registration|sign up)\b|"
    r"\[link(?:\s+(?:removed|redacted|omitted))?\]",
    re.IGNORECASE,
)


def _phase_d_original_investment_flag(message):
    withdrawal_payment = bool(
        WITHDRAWAL_RELEASE_PAYMENT.search(message)
        and SEPARATE_PAYMENT.search(message)
        and INVESTMENT_WITHDRAWAL_CONTEXT.search(message)
        and re.search(r"\b(?:send|pay|transfer|payment|fee|tax)\b", message, re.IGNORECASE)
    )
    linked_payment = None
    linked_release = None
    context_start = 0
    context_end = 0

    if withdrawal_payment:
        boundaries = list(
            re.finditer(r"[.!?](?=\s|$)|\n", message)
        )

        clauses = []
        start = 0

        for boundary in boundaries:
            end = boundary.start()
            if message[start:end].strip():
                clauses.append((start, end))
            start = boundary.end()

        if message[start:].strip():
            clauses.append((start, len(message)))

        for index, (start, end) in enumerate(clauses):
            payment = SEPARATE_PAYMENT.search(
                message, start, end
            )
            release = WITHDRAWAL_RELEASE_PAYMENT.search(
                message, start, end
            )

            if not payment or not release:
                continue

            previous_start = start

            if index > 0:
                prior_start, prior_end = clauses[index - 1]
                if "\n" not in message[prior_end:start]:
                    previous_start = prior_start

            if not INVESTMENT_WITHDRAWAL_CONTEXT.search(
                message, previous_start, end
            ):
                continue

            if not re.search(
                r"\b(?:send|pay|transfer)\b",
                message[start:end],
                re.IGNORECASE,
            ):
                continue

            linked_payment = payment
            linked_release = release
            context_start = previous_start
            context_end = end
            break

    if linked_payment is not None:
        payment_match = linked_payment
        fee_type_pattern = re.compile(
            r"\b(?:crypto\s+tax|income\s+tax|tax|processing\s+fee|clearance\s+fee|"
            r"network\s+fee|commission|verification\s+fee|release\s+fee|service\s+fee)\b",
            re.IGNORECASE,
        )
        fee_type_match = fee_type_pattern.search(
            message,
            payment_match.start(),
            payment_match.end(),
        )
        fee_type = fee_type_match.group(0) if fee_type_match else "payment"
        if fee_type_match and fee_type.casefold() in {"tax", "crypto tax", "income tax"}:
            payment_detail = fee_type + " payment"
        elif fee_type_match and fee_type.casefold().endswith("fee"):
            payment_detail = fee_type
        else:
            payment_detail = fee_type
        profit_pattern = re.compile(
            r"\btrading\s+profits?\b[^.!?\n]{0,24}\b(?:are\s+)?(?:ready|available)\b",
            re.IGNORECASE,
        )
        profit_match = profit_pattern.search(
            message, context_start, context_end
        )
        release_match = linked_release
        payment_span = _evidence_span(message, payment_match, "requested_payment", "withdrawal_release")
        fee_span = _evidence_span(message, fee_type_match, "stated_fee_type", "requested_payment")
        profit_span = _evidence_span(message, profit_match, "sender_claim", "withdrawal_context")
        release_span = _evidence_span(message, release_match, "withdrawal_release_condition")
        ledger = EvidenceLedger(
            observed_text=tuple(span for span in (payment_span, fee_span, profit_span, release_span) if span),
            sender_claims=(profit_span,) if profit_span else (),
            requested_actions=(payment_span,) if payment_span else (),
            analytical_conclusions=("separate payment is requested before withdrawal release",),
            verification_limits=("the message does not verify the sender or platform",),
        )
        profit_detail = (
            "the message says “" + _stl008_escape_evidence(profit_span.text) + "” and asks for "
            if profit_span else "the message asks for "
        )
        return (
            "Likely investment scam: " + profit_detail + "a separate " + payment_detail +
            " before it releases your withdrawal. Treat this payment demand as suspicious; "
            "this is an assessment of the message, not a verification of the sender or platform."
        )

    context = bool(INVESTMENT_CONTEXT.search(message))
    profit = bool(INVESTMENT_PROFIT_PROMISE.search(message))
    fee = bool(INVESTMENT_UPFRONT_FEE.search(message))
    urgency = bool(INVESTMENT_URGENCY.search(message))
    deposit_request = bool(INVESTMENT_DEPOSIT_REQUEST.search(message))
    if context and profit and (fee or urgency or deposit_request):
        asks = []
        if fee:
            asks.append("pay an upfront fee")
        if deposit_request:
            asks.append("deposit or transfer funds")
        if urgency:
            asks.append("act quickly because spots are said to be filling")
        action = " and ".join(asks) if asks else "take the requested action"
        followup_link = bool(TRADING_PROMOTION.search(message) and REGISTRATION_LINK.search(message))
        suffix = (
            " The follow-up also directs you to a supplied registration link."
            if followup_link else ""
        )
        return (
            "Likely investment scam: the message promises unusually high investment or "
            "trading profits and asks you to " + action + ". These combined claims and "
            "requests are warning signs; this assesses the message, not whether the sender "
            "or platform is legitimate." + suffix
        )

    promotional = bool(TRADING_PROMOTION.search(message))
    registration_link = bool(REGISTRATION_LINK.search(message) or ACCOUNT_LINK.search(message))
    if context and promotional and registration_link:
        low_weight_claims = []
        if re.search(r"\bzero fees?\b|\bno fees?\b", message, re.IGNORECASE):
            low_weight_claims.append("zero fees")
        if re.search(r"\bno KYC\b|\bno identity check\b", message, re.IGNORECASE):
            low_weight_claims.append("no identity check")
        detail = " It advertises " + " and ".join(low_weight_claims) + ", which alone does not establish a scam." if low_weight_claims else ""
        return (
            "Unverified trading promotion: the message offers trading signals or personal "
            "support and asks you to register or trade through a supplied link. "
            "The message alone does not establish whether the sender or platform is legitimate."
            + detail
        )

    relevant = re.search(r"\bdeposit\b", message, re.IGNORECASE) and re.search(
        r"\$\s*[\d,]+|\b(?:richest|profit|profits)\b", message, re.IGNORECASE
    )
    if relevant:
        return (
            "Insufficient evidence: the message mentions an investment-related amount or "
            "idea, but does not combine an unusually high profit promise with an upfront "
            "fee, pressure to act, or a request to deposit funds."
        )
    market_context = re.search(
        r"\b(?:futures|IPO|open interest|market update|prior close|Brent)\b",
        message,
        re.IGNORECASE,
    )
    if context or market_context:
        return (
            "No obvious investment-scam signals found: the message mentions investment or "
            "market topics, but does not make a high-profit pitch paired with a fee, urgency, "
            "or a request to deposit funds."
        )
    return None





def _phase_d_guaranteed_investment(message):
    clauses = re.split(r"[.!?](?=\s|$)|;|\n|,\s*(?:but|however)\s+", message, flags=re.IGNORECASE)

    for clause in clauses:
        if re.search(
            r"^\s*(?:never|do\s+not|don['’]t|avoid)\s+"
            r"(?:trust|believe|invest|accept)\b",
            clause, re.IGNORECASE
        ):
            continue
        if not re.search(
            r"\b(?:invest(?:ment|ing)?|trading|profits?|returns?)\b",
            clause, re.IGNORECASE
        ):
            continue

        if re.search(
            r"\b(?:not|never|cannot|can't|no)\b[^.!?;]{0,24}"
            r"\bguarantee(?:s|d)?\b",
            clause, re.IGNORECASE
        ):
            continue

        guaranteed = re.search(
            r"\bguarantee(?:s|d)?\b[^.!?;]{0,90}"
            r"\b(?:daily|weekly|monthly)\b[^.!?;]{0,35}"
            r"\b(?:profits?|returns?|gains?)\b",
            clause, re.IGNORECASE
        )

        risk_free = (
            re.search(
                r"\b(?:double|triple)\s+(?:your\s+)?"
                r"(?:money|investment|funds)\b",
                clause, re.IGNORECASE
            )
            and re.search(
                r"\b(?:zero risk|no risk|risk[- ]free)\b",
                clause, re.IGNORECASE
            )
        )

        if guaranteed or risk_free:
            return True

    return False


def _phase_d_withdrawal_payment(message):
    clauses = re.split(r"[.!?](?=\s|$)|;|\n|\bbut\b", message)

    for clause in clauses:
        if re.search(
            r"\b(?:do\s+not|don['’]t|never|need\s+not|"
            r"no\s+need\s+to|not\s+required\s+to)\b"
            r"[^.!?;]{0,30}\b(?:pay|send|transfer)\b",
            clause, re.IGNORECASE
        ):
            continue

        if re.search(
            r"\b(?:pay|send|transfer)\b[^.!?;\n]{0,45}"
            r"\b(?:separate|additional|upfront)\b[^.!?;\n]{0,25}"
            r"\b(?:tax|fee|charge|payment)\b[^.!?;\n]{0,60}"
            r"\b(?:before|prior to)\s+"
            r"(?:you\s+)?withdraw(?:ing|al)?\b",
            clause, re.IGNORECASE
        ):
            return True

    return False


def _investment_flag(message):
    original = _phase_d_original_investment_flag(message)

    if original and original.startswith("Likely investment scam:"):
        return original

    if _phase_d_withdrawal_payment(message):
        return (
            "Likely investment scam: the message demands a separate "
            "payment before withdrawing funds. This payment condition "
            "is suspicious. Verify the platform independently."
        )

    if _phase_d_guaranteed_investment(message):
        return (
            "Likely investment scam: the message promises guaranteed "
            "investment gains or unusually high risk-free returns. "
            "Such promises are warning signs, not proof of the "
            "sender's identity or legitimacy."
        )

    return original




# Romance-related financial manipulation requires explicit relationship context
# plus an actionable financial request and independently suspicious evidence.
RELATIONSHIP_CONTEXT = re.compile(
    r"\b(?:i\s+love\s+you|love\s+you|my\s+love|honey|darling|sweetheart|"
    r"baby|babe|my\s+(?:partner|boyfriend|girlfriend|husband|wife|fianc[eé]))\b",
    re.IGNORECASE,
)
DATING_SERVICE = re.compile(
    r"\b(?:dating\s+(?:club|agency|service)|exclusive\s+dating\s+club)\b",
    re.IGNORECASE,
)
DATING_MATCH_OFFER = re.compile(
    r"\b(?:connect|match|matches|find|send)\b[^.!?\n]{0,90}"
    r"\b(?:local\s+(?:ladies|women|people)|matches|someone|people\s+nearby)\b|"
    r"\b(?:matches|dating\s+matches)\b[^.!?\n]{0,90}"
    r"\b(?:nearby|near\s+you|local)\b",
    re.IGNORECASE,
)
DATING_LOCATION_REQUEST = re.compile(
    r"\b(?:share|send|provide|tell\s+us|give\s+us)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:city|location)\b",
    re.IGNORECASE,
)
DATING_PAYMENT_REQUEST = re.compile(
    r"\b(?:pay|send|transfer|purchase|buy)\b[^.!?\n]{0,80}"
    r"\b(?:membership|subscription|payment|fee|charge)\b|"
    r"\b(?:membership|subscription)\s+fee\b",
    re.IGNORECASE,
)
EMERGENCY_DEADLINE = re.compile(
    r"\b(?:within|in|by)\s+(?:\d+|one|two|three|four|five|six|seven|eight|nine|ten)\s+"
    r"(?:hours?|days?)\b|"
    r"\b(?:have|has)\s+(?:only\s+)?(?:\d+|one|two|three|four|five|six|seven|eight|nine|ten)\s+"
    r"(?:hours?|days?)\s+to\s+(?:pay|send|settle)\b|"
    r"\b(?:by|before|no\s+later\s+than)\s+"
    r"(?:(?:next|this|coming)\s+)?"
    r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\b|"
    r"\b(?:deadline|expires?\s+in|before\s+(?:the\s+)?deadline)\b",
    re.IGNORECASE,
)
EMERGENCY_LOSS = re.compile(
    r"\b(?:destroy(?:ed|s|ing)?|confiscat(?:ed|e)|seiz(?:ed|ure)|forfeit(?:ed)?|"
    r"will\s+be\s+lost|lose\s+(?:the\s+)?(?:shipment|package|cargo|funds?))\b",
    re.IGNORECASE,
)
EMERGENCY_THREAT_RELATION = re.compile(
    r"\b(?P<object>(?:the\s+)?(?:shipment|package|cargo|funds?|money|property|account))\b"
    r"[^.!?\n]{0,70}\b(?P<event>destroy(?:ed|s|ing)?|confiscat(?:ed|e)|"
    r"seiz(?:ed|ure)|forfeit(?:ed)?|(?:will\s+be\s+)?lost)\b|"
    r"\b(?P<event_after>destroy(?:ed|s|ing)?|confiscat(?:ed|e)|seiz(?:ed|ure)|"
    r"forfeit(?:ed)?|(?:will\s+be\s+)?lost)\b[^.!?\n]{0,70}"
    r"\b(?P<object_after>(?:the\s+)?(?:shipment|package|cargo|funds?|money|property|account))\b",
    re.IGNORECASE,
)
DIRECT_FINANCIAL_REQUEST = re.compile(
    r"\b(?:lend|loan)\s+(?:me|us)\b|"
    r"\b(?:could|can|would)\s+you\s+(?:lend|loan|send|transfer|pay)\b|"
    r"\b(?:please\s+)?send\s+me\s+(?:the\s+)?(?:money|\$)|"
    r"\b(?:pay|cover)\b[^.!?\n]{0,50}\b(?:for\s+me|my\s+(?:fee|shipment|customs))\b",
    re.IGNORECASE,
)
REPAYMENT_PROMISE = re.compile(
    r"\b(?:promise|will|i\s+will)\b[^.!?\n]{0,50}\b(?:repay|pay\s+you\s+back|return\s+the\s+money)\b",
    re.IGNORECASE,
)


_INVESTMENT_NOT_EVALUATED = object()


def _phase_e_original_romance_flag(message, investment_verdict=_INVESTMENT_NOT_EVALUATED):
    relationship = RELATIONSHIP_CONTEXT.search(message)
    emergency = bool(
        EMERGENCY_DEADLINE.search(message)
        and EMERGENCY_LOSS.search(message)
        and DIRECT_FINANCIAL_REQUEST.search(message)
    )

    if relationship and emergency:
        cue = relationship.group(0)
        deadline_match = EMERGENCY_DEADLINE.search(message)
        loss_match = EMERGENCY_LOSS.search(message)
        threat_match = EMERGENCY_THREAT_RELATION.search(message)
        threat_text = threat_match.group(0) if threat_match else loss_match.group(0)
        object_group = "object" if threat_match and threat_match.group("object") else "object_after"
        object_span = (
            EvidenceSpan(
                "threatened_object",
                threat_match.group(object_group).strip(),
                threat_match.start(object_group),
                threat_match.end(object_group),
                "threat_object",
            )
            if threat_match else None
        )
        threat_span = _evidence_span(message, threat_match or loss_match, "observed_threat", "threat_event")
        deadline_span = _evidence_span(message, deadline_match, "observed_deadline")
        request_match = DIRECT_FINANCIAL_REQUEST.search(message)
        request_span = _evidence_span(message, request_match, "requested_financial_action")
        fee = re.search(
            r"\$\s*[\d,]+(?:\.\d{2})?\s+(?:clearance|customs|shipping|delivery)\s+fee",
            message,
            re.IGNORECASE,
        )
        fee_span = _evidence_span(message, fee, "stated_fee")
        ledger = EvidenceLedger(
            observed_text=tuple(span for span in (threat_span, object_span, deadline_span, fee_span) if span),
            sender_claims=(threat_span,) if threat_span else (),
            requested_actions=(request_span,) if request_span else (),
            analytical_conclusions=("romance-related emergency financial warning",),
            verification_limits=("message claims are unverified",),
        )
        fee_detail = " and cites “" + _stl008_escape_evidence(fee.group(0)) + "”" if fee else ""
        return (
            "Likely romance scam: the message uses relationship language (“" + _stl008_escape_evidence(cue) +
            "”) while describing an urgent threat (“" + _stl008_escape_evidence(threat_text) + "”) and a deadline (“" +
            _stl008_escape_evidence(deadline_match.group(0)) + "”)" + fee_detail + ", then asks for money. This combination is a warning sign; "
            "the message’s claims are unverified."
        )

    if relationship:
        investment = (
            _investment_flag(message)
            if investment_verdict is _INVESTMENT_NOT_EVALUATED
            else investment_verdict
        )
        if (
            investment
            and investment.startswith("Likely investment scam:")
            and INVESTMENT_PROFIT_PROMISE.search(message)
            and INVESTMENT_DEPOSIT_REQUEST.search(message)
        ):
            return (
                "Likely romance-related financial manipulation and investment scam: the "
                "message uses relationship language (“" + _stl008_escape_evidence(relationship.group(0)) +
                "”), promises unusually high investment profits, and asks for a deposit. "
                "These combined claims and requests are warning signs; this assesses the "
                "message, not the sender or platform."
            )

    if DATING_SERVICE.search(message) and DATING_MATCH_OFFER.search(message):
        location = DATING_LOCATION_REQUEST.search(message)
        payment_match = DATING_PAYMENT_REQUEST.search(message)
        request = (
            " It asks for a city or location to suggest nearby matches; that wording does "
            "not by itself specify an exact address."
            if location else ""
        )
        if payment_match:
            fee_match = re.search(r"\b(?:membership|subscription)\s+fee\b", payment_match.group(0), re.IGNORECASE)
            stated_payment = fee_match.group(0) if fee_match else "payment"
            payment_span = _evidence_span(message, payment_match, "requested_payment")
            ledger = EvidenceLedger(
                observed_text=(payment_span,) if payment_span else (),
                requested_actions=(payment_span,) if payment_span else (),
                analytical_conclusions=("unverified dating promotion",),
                verification_limits=("a fee alone does not establish fraud",),
            )
            payment_detail = (
                " It requests a " + stated_payment + "; that fee alone does not establish a scam."
            )
        else:
            payment_detail = " It does not establish a scam or include a payment demand."
        return (
            "Unverified dating promotion: the message advertises a dating service and "
            "offers local matches." + payment_detail + request
        )

    if emergency:
        loss_match = EMERGENCY_LOSS.search(message)
        threat_match = EMERGENCY_THREAT_RELATION.search(message)
        deadline_match = EMERGENCY_DEADLINE.search(message)
        request_match = DIRECT_FINANCIAL_REQUEST.search(message)
        fee = re.search(
            r"\$\s*[\d,]+(?:\.\d{2})?\s+(?:clearance|customs|shipping|delivery)\s+fee",
            message,
            re.IGNORECASE,
        )
        repayment = REPAYMENT_PROMISE.search(message)
        threat_span = _evidence_span(message, threat_match or loss_match, "observed_threat", "threat_event")
        request_span = _evidence_span(message, request_match, "requested_financial_action")
        deadline_span = _evidence_span(message, deadline_match, "observed_deadline")
        object_span = None
        if threat_match:
            object_group = "object" if threat_match.group("object") else "object_after"
            object_span = EvidenceSpan(
                "threatened_object", threat_match.group(object_group).strip(),
                threat_match.start(object_group), threat_match.end(object_group), "threat_object"
            )
        fee_span = _evidence_span(message, fee, "stated_fee")
        repayment_span = _evidence_span(message, repayment, "stated_repayment_promise")
        ledger = EvidenceLedger(
            observed_text=tuple(span for span in (threat_span, object_span, deadline_span, fee_span, repayment_span) if span),
            sender_claims=(threat_span,) if threat_span else (),
            requested_actions=(request_span,) if request_span else (),
            analytical_conclusions=("emergency financial request warning",),
            verification_limits=("situation must be verified independently",),
        )
        details = []
        if loss_match:
            loss_detail = threat_span.text if threat_span else loss_match.group(0)
            details.append("a threatened loss (“" + _stl008_escape_evidence(loss_detail) + "”)")
        if deadline_match:
            details.append("a deadline (“" + _stl008_escape_evidence(deadline_span.text) + "”)")
        if request_match:
            details.append("the request “" + _stl008_escape_evidence(_sentence_containing(message, request_match.start())) + "”")
        else:
            details.append("a request for a loan or money")
        if fee:
            details.append("a fee of “" + _stl008_escape_evidence(fee_span.text) + "”")
        if repayment:
            details.append("a promise to repay")
        if len(details) > 1:
            evidence = ", ".join(details[:-1]) + " and " + details[-1]
        else:
            evidence = details[0]
        return (
            "Suspicious emergency financial request: the message combines " + evidence +
            ". Do not treat this as evidence of a romantic relationship; verify the "
            "situation independently before sending money."
        )
    return None





def _phase_e_clauses(message):
    return re.split(
        r"[.!?](?=\s|$)|;|\n|,\s*(?:but|however)\s+",
        message,
        flags=re.IGNORECASE
    )


def _phase_e_protective(clause):
    return bool(re.search(
        r"^\s*(?:never|do\s+not|don['’]t|avoid)\s+"
        r"(?:ever\s+)?(?:pay|send|share|provide|buy|"
        r"purchase|transfer|trust)\b|"
        r"\b(?:do\s+not|does\s+not|don['’]t|never|"
        r"no\s+need\s+to)\s+"
        r"(?:need\s+to\s+)?(?:require|pay|send|"
        r"share|provide|buy|purchase|transfer)\b",
        clause, re.IGNORECASE
    ))


def _romance_and_dating_flag(
    message, investment_verdict=_INVESTMENT_NOT_EVALUATED
):
    original = _phase_e_original_romance_flag(
        message, investment_verdict
    )

    if original:
        return original

    clauses = _phase_e_clauses(message)

    for index, clause in enumerate(clauses):

        if _phase_e_protective(clause):
            continue

        context = " ".join(
            clauses[max(0, index - 2):index + 1]
        )

        if not RELATIONSHIP_CONTEXT.search(context):
            continue

        gift_cards = bool(re.search(
            r"\b(?:buy|purchase|send)\b[^.!?;]{0,65}"
            r"\bgift cards?\b",
            clause, re.IGNORECASE
        ))

        codes = bool(re.search(
            r"\b(?:send|share|provide)\b[^.!?;]{0,40}"
            r"\b(?:codes?|PINs?)\b",
            clause, re.IGNORECASE
        ))

        previous_gift_cards = False

        if index > 0:
            previous = clauses[index - 1]

            if not _phase_e_protective(previous):
                previous_gift_cards = bool(re.search(
                    r"\b(?:buy|purchase|send)\b[^.!?;]{0,65}"
                    r"\bgift cards?\b",
                    previous, re.IGNORECASE
                ))

        if (gift_cards or previous_gift_cards) and codes:
            return (
                "Likely romance scam: the message combines "
                "relationship language with a request for gift "
                "cards and their codes. These are warning signs, "
                "not verification of the sender's identity."
            )

        financial_request = bool(re.search(
            r"\b(?:send|transfer|lend|loan)\b[^.!?;]{0,45}"
            r"\b(?:money|funds|cash)\b",
            clause, re.IGNORECASE
        ))

        if not financial_request:
            continue

        if re.search(
            r"\b(?:for an unrelated purchase|"
            r"for a different purchase|"
            r"for another service|"
            r"for an unrelated matter)\b",
            clause, re.IGNORECASE
        ):
            continue

        if re.search(
            r"\b(?:medical bill|medical emergency|emergency|"
            r"plane ticket|flight ticket|travel expenses?|"
            r"bank account is frozen|account is frozen)\b",
            context, re.IGNORECASE
        ):
            return (
                "Suspicious romance-related financial request: "
                "the message uses relationship language and "
                "requests money in connection with a claimed "
                "emergency, travel expense, or financial difficulty. "
                "This does not establish that the relationship is "
                "fraudulent. Verify the situation independently "
                "before sending money."
            )

    return None




# Recovery and law-enforcement impersonation checks rely on claimed identity or
# concrete recovery pitches plus suspicious actions, not agency names alone.
LAW_ENFORCEMENT_AGENCY = (
    r"(?:FBI(?:\s*[-–]\s*IC3)?|IC3|police(?:\s+department)?|law enforcement|"
    r"sheriff(?:'s office)?|DEA|U\.?S\.? Marshals?|Secret Service|"
    r"Homeland Security|Interpol|RCMP)"
)
AGENCY_AFFILIATION = re.compile(
    r"\b(?:i|we)\s+(?:am|['’]m|work|serve|represent|have been assigned)\b"
    r"[^.!?\n]{0,60}\b" + LAW_ENFORCEMENT_AGENCY + r"\b|"
    r"\b(?:this is|speaking as|you are speaking to)\b[^.!?\n]{0,40}\b"
    + LAW_ENFORCEMENT_AGENCY + r"\b[^.!?\n]{0,30}\b"
    r"(?:agent|officer|official|investigator|representative)\b|"
    r"\b(?:i am|i['’]m|we are|we['’]re)\b[^.!?\n]{0,35}\b"
    + LAW_ENFORCEMENT_AGENCY + r"\s+(?:agent|officer|official|investigator|representative)\b",
    re.IGNORECASE,
)
RECOVERY_OFFER = re.compile(
    r"\b(?:recover|retrieve|reclaim|get back)\b[^.!?\n]{0,100}"
    r"\b(?:funds?|money|losses|bitcoin|crypto(?:currency)?|assets?|stolen|victims?)\b|"
    r"\b(?:funds?|money|losses|bitcoin|crypto(?:currency)?|assets?|stolen)\b"
    r"[^.!?\n]{0,100}\b(?:recover|retrieve|reclaim|get back)\b|"
    r"\b(?:recovery|retrieval)\b[^.!?\n]{0,70}"
    r"\b(?:expert|advisor|specialist|service|team|funds?|money)\b",
    re.IGNORECASE,
)
RECOVERY_VICTIM_LIST = re.compile(
    r"\b(?:list|database|records?)\b[^.!?\n]{0,70}"
    r"\b(?:previous|past|other|scam|fraud)\b[^.!?\n]{0,40}\b(?:victims?|targets?)\b|"
    r"\b(?:previous|past|other)\s+(?:scam|fraud)\s+victims?\b[^.!?\n]{0,70}"
    r"\b(?:list|database|records?)\b",
    re.IGNORECASE,
)
RECOVERY_EXPERT = re.compile(
    r"\b(?:recovery|tech|technical|crypto|funds?)\s+"
    r"(?:expert|advisor|adviser|specialist|professional)\b",
    re.IGNORECASE,
)
RECOVERY_SUCCESS = re.compile(
    r"\b(?:successfully|success story|case study|testimonial)\b[^.!?\n]{0,80}"
    r"\b(?:recover(?:ed)?|retrieve(?:d)?|reclaim(?:ed)?|got back)\b|"
    r"\b(?:recover(?:ed)?|retrieve(?:d)?|reclaim(?:ed)?|got back)\b"
    r"[^.!?\n]{0,80}\b(?:my|our|their)\s+(?:funds?|money|bitcoin|crypto)\b",
    re.IGNORECASE,
)
RECOVERY_GROUP = re.compile(
    r"\b(?:join|invite|invitation|private|exclusive)\b[^.!?\n]{0,60}"
    r"\b(?:telegram|whatsapp|signal|messaging|victim|recovery)\s+(?:victim\s+)?"
    r"(?:group|chat|community)\b|"
    r"\b(?:telegram|whatsapp|signal)\b[^.!?\n]{0,60}"
    r"\b(?:victim|recovery)\s+(?:group|chat|community)\b",
    re.IGNORECASE,
)
RECOVERY_ADVANCE_FEE = re.compile(
    r"\b(?:advance|upfront|processing|release|recovery|service)\s+fee\b|"
    r"\bfee\b[^.!?\n]{0,60}\b(?:before|prior to|in advance)\b",
    re.IGNORECASE,
)
LAW_ENFORCEMENT_DEMAND = re.compile(
    r"\b(?:pay|send|transfer|wire|purchase|buy)\b[^.!?\n]{0,80}"
    r"(?:\$\s*[\d,]+|\b(?:gift cards?|bitcoin|crypto|cash|money)\b)|"
    r"\b(?:warrant|arrest|criminal charges|detained|avoid being arrested)\b|"
    r"\b(?:provide|send|share|give|enter)\b[^.!?\n]{0,60}"
    r"\b(?:password|verification code|security code|SSN|social security number|"
    r"bank account|gift cards?|bitcoin|crypto)\b",
    re.IGNORECASE,
)
RECOVERY_MESSAGING = re.compile(
    r"\b(?:whatsapp|telegram|signal|private message|direct message|dm me|"
    r"messaging app|messenger)\b",
    re.IGNORECASE,
)


def _phase_d_original_recovery_flag(message):
    affiliation = bool(AGENCY_AFFILIATION.search(message))
    offer = bool(RECOVERY_OFFER.search(message))
    victim_list = bool(RECOVERY_VICTIM_LIST.search(message))
    expert = bool(RECOVERY_EXPERT.search(message))
    success = bool(RECOVERY_SUCCESS.search(message))
    group = bool(RECOVERY_GROUP.search(message))
    fee = bool(RECOVERY_ADVANCE_FEE.search(message))
    messaging = bool(RECOVERY_MESSAGING.search(message))

    recovery_scam = bool(
        (offer and (victim_list or expert or success or group or fee or messaging))
        or (victim_list and (group or success or expert))
        or (fee and offer)
    )
    law_scam = affiliation and bool(
        recovery_scam or LAW_ENFORCEMENT_DEMAND.search(message)
    )
    if not recovery_scam and not law_scam:
        return None

    if law_scam and recovery_scam:
        label = "Likely law enforcement impersonation and recovery scam"
    elif law_scam:
        label = "Likely law enforcement impersonation scam"
    else:
        label = "Likely recovery scam"

    details = []
    if affiliation:
        agency_match = re.search(LAW_ENFORCEMENT_AGENCY, message, re.IGNORECASE)
        agency_name = agency_match.group(0) if agency_match else "law enforcement"
        details.append("the sender claims an affiliation with " + agency_name)
    if RECOVERY_VICTIM_LIST.search(message):
        details.append("it refers to a list of previous scam victims")
    if expert:
        details.append("it presents a supposed recovery or technical expert")
    if success:
        details.append("it cites an unverified success story about recovered funds")
    if group:
        details.append("it invites the reader to a private messaging or victim group")
    if fee:
        details.append("it asks for an advance or processing fee")
    if offer:
        details.append("it discusses recovering or retrieving funds")
    if re.search(r"\bhow much\b[^.!?\n]{0,60}\b(?:lose|lost)\b", message, re.IGNORECASE):
        details.append("it asks how much the reader lost")
    if affiliation and re.search(r"\b(?:warrant|arrest|criminal charges|detained|avoid being arrested)\b", message, re.IGNORECASE):
        details.append("it threatens arrest or legal action")
    payment_demand = bool(re.search(
        r"\b(?:pay|send|transfer|wire|purchase|buy)\b[^.!?\n]{0,80}"
        r"(?:\$\s*[\d,]+|\b(?:gift cards?|bitcoin|crypto|cash|money)\b)",
        message,
        re.IGNORECASE,
    ))
    if affiliation and payment_demand:
        details.append("it demands payment")
    if affiliation and LAW_ENFORCEMENT_DEMAND.search(message) and not payment_demand and not re.search(
        r"\b(?:warrant|arrest|criminal charges|detained|avoid being arrested)\b", message, re.IGNORECASE
    ):
        details.append("it asks for sensitive information")
    if messaging and not group:
        details.append("it proposes contact through a messaging app")
    explanation = "; ".join(details) or "it makes an unsolicited recovery pitch"

    if law_scam and recovery_scam:
        advice = (
            " IC3 does not contact victims or recover funds through messaging apps. "
            "Verify independently at IC3.gov or through the agency’s official channels."
            if re.search(r"\bIC3\b", message, re.IGNORECASE) and messaging
            else " Verify any agency claim independently through official channels; do not rely on the sender’s contact details."
        )
    elif law_scam:
        advice = " Verify any agency claim independently through the agency’s official channels; do not rely on the sender’s contact details."
    else:
        advice = " Treat unsolicited recovery claims as unverified. Independently contact the relevant bank, platform, or official reporting channel instead of relying on this message."
        if fee:
            advice += " Do not pay an advance fee based only on this message."
    return label + ": " + explanation + ". These details are warning signs, not proof of the sender’s identity or that funds were recovered." + advice





def _phase_d_recovery_context(message):
    clauses = re.split(
        r"(?<=[.!?])\s+|;\s*|\n|,\s*(?:but|however)\s+", message, flags=re.IGNORECASE
    )

    retained = []

    for clause in clauses:
        protective = re.search(
            r"^\s*(?:never|do\s+not|don['’]t|avoid)\s+"
            r"(?:ever\s+)?(?:pay|send|transfer)\b",
            clause, re.IGNORECASE
        )

        negated = re.search(
            r"\b(?:cannot|can't|can\s+not|do\s+not|"
            r"does\s+not|don['’]t|never)\s+"
            r"(?:guarantee|require|request|demand)\b",
            clause, re.IGNORECASE
        )

        unrelated = re.search(
            r"\b(?:for a different purchase|"
            r"for another purchase|for an unrelated service)\b",
            clause, re.IGNORECASE
        )

        if protective or negated or unrelated:
            continue

        retained.append(clause)

    if len(retained) == len(clauses):
        return message

    return " ".join(retained)


def _recovery_and_law_enforcement_flag(message):
    context = _phase_d_recovery_context(message)

    if not context.strip():
        return None

    original = _phase_d_original_recovery_flag(context)

    recovery_context = bool(re.search(
        r"\brecover(?:ed|ing|y)?\b[^.!?;\n]{0,65}"
        r"\b(?:funds?|money|losses|cryptocurrency|specialists?|services?)\b"
        r"|\bretriev(?:e|ing)\b[^.!?;\n]{0,65}"
        r"\b(?:money|funds?|losses)\b",
        context, re.IGNORECASE
    ))

    fee = bool(re.search(
        r"\b(?:pay|requires?|send|transfer)\b[^.!?;\n]{0,65}"
        r"\b(?:processing charge|advance payment|release fee|"
        r"upfront fee|recovery fee)\b",
        context, re.IGNORECASE
    ))

    guarantee = bool(re.search(
        r"\brecovery\s+(?:specialists?|experts?|services?|teams?)\b"
        r"[^.!?;\n]{0,40}\bguarantee(?:s|d)?\b"
        r"[^.!?;\n]{0,75}"
        r"\b(?:returned|recovered|retrieved)\b",
        context, re.IGNORECASE
    ))

    recovery = bool(
        (recovery_context and fee) or guarantee
    )

    authority = bool(re.search(
        r"\b(?:i am|i['’]m|we are|we['’]re)\s+"
        r"(?:a\s+|an\s+)?"
        r"(?:federal agent|government investigator)\b"
        r"|\bthis is\s+(?:the\s+)?police department\b",
        context, re.IGNORECASE
    ))

    threat = bool(re.search(
        r"\b(?:avoid|face|prevent)\s+(?:an?\s+)?arrest\b",
        context, re.IGNORECASE
    ))

    unusual_payment = bool(re.search(
        r"\b(?:pay|send|purchase|buy)\b[^.!?;\n]{0,80}"
        r"\b(?:gift cards?|bitcoin|crypto)\b",
        context, re.IGNORECASE
    ))

    law = authority and (threat or unusual_payment or recovery)

    if original and not law:
        return original

    if original and original.startswith(
        "Likely law enforcement impersonation"
    ):
        return original

    if not recovery and not law:
        return original

    details = []

    if law:
        details.append(
            "the sender claims law enforcement or government authority"
        )

    if threat:
        details.append("it threatens arrest")

    if unusual_payment:
        details.append("it requests an unusual payment method")

    if recovery_context and fee:
        details.append(
            "it requests payment in connection with recovering funds"
        )

    if guarantee:
        details.append("it guarantees the return of lost or stolen funds")

    if law and recovery:
        label = "Likely law enforcement impersonation and recovery scam"
    elif law:
        label = "Likely law enforcement impersonation scam"
    else:
        label = "Likely recovery scam"

    return (
        label + ": " + "; ".join(details) +
        ". These details are warning signs, not proof of the sender's "
        "identity. Verify claims independently through official channels."
    )




# Celebrity claims are treated as unverified identity claims, never as proof of fraud.
# Giveaway warnings require a claimed prize plus additional suspicious actions.
CELEBRITY_NAME = re.compile(
    r"\b(?:Jennifer(?:\s+Joanna)?\s+Aniston|Taylor\s+Swift|"
    r"Keanu\s+Reeves|Dwayne\s+Johnson|Oprah(?:\s+Winfrey)?|"
    r"Tom\s+Hanks|Leonardo\s+DiCaprio|Ellen\s+DeGeneres)\b",
    re.IGNORECASE,
)
CELEBRITY_IDENTITY_CLAIM = re.compile(
    r"\b(?:i\s+am|i['’]m|it['’]s\s+me)\s+(?:the\s+)?",
    re.IGNORECASE,
)
PERSONAL_FAVOR_REQUEST = re.compile(
    r"\b(?:help\s+me|could\s+you\s+help|i\s+want(?:ed)?\s+you\s+to\s+help)\b"
    r"[^.!?\n]{0,100}\b(?:store|shop|shopping|errand|pick\s+up|get\s+something)\b|"
    r"\b(?:get|go|get me|pick up)\b[^.!?\n]{0,70}\b(?:store|shop|errand)\b",
    re.IGNORECASE,
)
GIVEAWAY_CONTEXT = re.compile(
    r"\b(?:giveaway|give\s+away|winner|won|prize|reward|shortlisted)\b",
    re.IGNORECASE,
)
HIGH_VALUE_PRIZE = re.compile(
    r"\b(?:MacBook(?:\s+Air|\s+Pro)?|iPhone|iPad|PlayStation\s*5|PS5|"
    r"Xbox(?:\s+Series\s+[XS])?|gaming\s+console|luxury\s+car)\b",
    re.IGNORECASE,
)
PERSONAL_INFO_REQUEST = re.compile(
    r"\b(?:send|provide|share|submit|give|reply\s+with|enter)\b"
    r"[^.!?\n]{0,100}\b(?:your\s+)?(?:full\s+)?(?:name|address|email|phone number|"
    r"date of birth|passport|identity information)\b|"
    r"\b(?:name|address|email|phone number|date of birth|passport)\b"
    r"[^.!?\n]{0,80}\b(?:send|provide|share|submit|give|reply with|for delivery)\b",
    re.IGNORECASE,
)
PRICED_SHIPPING_OPTIONS = re.compile(
    r"\b(?:UPS|FedEx|DHL|delivery option|shipping option)\b[^.!?\n]{0,70}"
    r"\$\s*[\d,]+(?:\.\d{2})?",
    re.IGNORECASE,
)
EXPLICIT_ADVANCE_FEE = re.compile(
    r"\b(?:pay|send|transfer)\b[^.!?\n]{0,100}"
    r"\$\s*[\d,]+(?:\.\d{2})?[^.!?\n]{0,50}"
    r"\b(?:shipping|delivery|handling|advance|release)\s+fee\b|"
    r"\b(?:shipping|delivery|handling|advance|release)\s+fee\b"
    r"[^.!?\n]{0,100}\b(?:pay|send|transfer)\b[^.!?\n]{0,60}"
    r"\$\s*[\d,]+(?:\.\d{2})?",
    re.IGNORECASE,
)
FREE_PUBLIC_GIVEAWAY = re.compile(
    r"\bfree\s+to\s+enter\b[\s\S]{0,200}"
    r"\bno\s+(?:purchase|payment)\s+(?:or\s+)?(?:payment\s+)?(?:is\s+)?necessary\b"
    r"[\s\S]{0,200}\bwinners?\b[\s\S]{0,100}\bpublic\b|"
    r"\bno\s+(?:purchase|payment)\s+(?:or\s+)?(?:payment\s+)?(?:is\s+)?necessary\b"
    r"[\s\S]{0,200}\bwinners?\b[\s\S]{0,100}\bpublic\b",
    re.IGNORECASE,
)
UNSOLICITED_REWARD_CUE = re.compile(
    r"\b(?:noticed|saw)\s+your\s+(?:recent\s+)?activity\b[^.!?\n]{0,100}"
    r"\b(?:decided|wanted)\s+to\s+reward\b|"
    r"\b(?:selected|shortlisted)\s+you\b[^.!?\n]{0,80}\b(?:reward|giveaway|prize)\b",
    re.IGNORECASE,
)


def _phase_e_original_celebrity_flag(message):
    identity = CELEBRITY_IDENTITY_CLAIM.search(message)
    celeb = CELEBRITY_NAME.search(message)
    identity_claim = bool(identity and celeb and celeb.start() >= identity.end() and
                          celeb.start() - identity.end() <= 45)
    giveaway = bool(GIVEAWAY_CONTEXT.search(message))
    valuable_prize = bool(HIGH_VALUE_PRIZE.search(message))
    info_request = bool(PERSONAL_INFO_REQUEST.search(message))
    shipping_options = bool(PRICED_SHIPPING_OPTIONS.search(message))
    advance_fee = bool(EXPLICIT_ADVANCE_FEE.search(message))
    celebrity_giveaway = bool(re.search(r"\bcelebrity\s+giveaway\b", message, re.IGNORECASE))

    newsletter_only_pattern = re.compile(
        r"(?:please\s+)?"
        r"(?:send|provide|share|submit|give|reply\s+with|enter)\s+"
        r"(?:your\s+)?email(?:\s+address)?\s+"
        r"(?:for|to\s+(?:receive|get|subscribe\s+to))\s+"
        r"(?:(?:our|the|my)\s+)?"
        r"(?:(?:weekly|monthly|daily)\s+)?newsletter",
        re.IGNORECASE,
    )

    info_clauses = [
        clause.strip()
        for clause in re.split(r";|\n|[.!?](?=\s|$)", message)
        if PERSONAL_INFO_REQUEST.search(clause)
    ]

    newsletter_only = (
        bool(info_clauses)
        and all(
            newsletter_only_pattern.fullmatch(clause)
            for clause in info_clauses
        )
    )

    if (
        giveaway
        and valuable_prize
        and newsletter_only
        and not shipping_options
        and not advance_fee
        and not celebrity_giveaway
        and not identity_claim
        and not UNSOLICITED_REWARD_CUE.search(message)
    ):
        return (
            "Unverified giveaway promotion: the message promises "
            "expensive electronics or other high-value prizes and "
            "asks for an email address to receive a newsletter. "
            "These details alone do not establish a scam or verify "
            "the giveaway. Verify independently through the platform's "
            "public channel before providing information."
        )

    if giveaway and (celebrity_giveaway or valuable_prize) and (info_request or shipping_options or advance_fee):
        reasons = []
        if celebrity_giveaway or identity_claim:
            reasons.append("it is presented as a celebrity giveaway")
        if valuable_prize:
            reasons.append("it promises expensive electronics or other high-value prizes")
        if UNSOLICITED_REWARD_CUE.search(message):
            reasons.append("it makes an unsolicited reward offer after noticing the reader’s channel activity")
        if info_request:
            purposes = set()
            passport_requested = False
            passport_for_prize = False
            unspecified_purpose = False

            for clause in re.split(
                r";|\n|[.!?](?=\s|$)", message
            ):
                for match in PERSONAL_INFO_REQUEST.finditer(clause):
                    request_text = clause[match.start():]

                    passport_action = bool(re.search(
                        r"\b(?:send|provide|share|submit|give|enter|reply\s+with)\s+"
                        r"(?:your\s+)?(?:a\s+copy\s+of\s+)?passport\b",
                        request_text,
                        re.IGNORECASE,
                    ))

                    prize_claim = bool(re.search(
                        r"\b(?:to\s+claim|to\s+receive|to\s+collect|for)\s+"
                        r"(?:your\s+|the\s+)?prize\b",
                        request_text,
                        re.IGNORECASE,
                    ))

                    if passport_action:
                        passport_requested = True
                        if prize_claim:
                            passport_for_prize = True

                    if re.search(
                        r"\b(?:for|to\s+(?:receive|get|subscribe\s+to))"
                        r"\b[^.!?;]{0,50}\bnewsletter\b",
                        request_text,
                        re.IGNORECASE,
                    ):
                        purposes.add("newsletter")

                    elif re.search(
                        r"\b(?:for\s+(?:prize\s+)?delivery|"
                        r"to\s+(?:arrange|complete)\s+(?:the\s+)?delivery|"
                        r"to\s+(?:deliver|ship)\s+(?:your|the)\s+prize)\b",
                        request_text,
                        re.IGNORECASE,
                    ):
                        purposes.add("delivery")

                    elif prize_claim:
                        purposes.add("prize_claim")

                    else:
                        unspecified_purpose = True

            if "newsletter" in purposes:
                reasons.append(
                    "it asks for personal information for a newsletter"
                )

            if "delivery" in purposes:
                reasons.append(
                    "it asks for personal information for delivery"
                )

            if passport_for_prize:
                reasons.append(
                    "it asks for a passport to claim the prize"
                )
            elif passport_requested:
                reasons.append("it asks for a passport")

            if "prize_claim" in purposes and not passport_for_prize:
                reasons.append(
                    "it asks for personal information to claim the prize"
                )

            if unspecified_purpose or (
                not purposes and not passport_for_prize
            ):
                reasons.append(
                    "it asks for personal information "
                    "without a clearly stated purpose"
                )
        if shipping_options:
            reasons.append("it lists priced courier or delivery options")
        if advance_fee:
            reasons.append("it explicitly asks for an advance shipping or delivery fee before the prize is delivered")
        evidence = "; ".join(reasons)
        label = "Likely celebrity giveaway scam" if (celebrity_giveaway or identity_claim) else "Likely fraudulent giveaway"
        wording = (
            " The message lists delivery choices and prices, but it does not explicitly say that you must pay them."
            if shipping_options and not advance_fee else ""
        )
        return (
            label + ": " + evidence + ". These combined details are warning signs, "
            "not proof about the sender or giveaway." + wording +
            " Verify through the platform’s public channel independently; do not rely on supplied contact details."
        )

    if giveaway and FREE_PUBLIC_GIVEAWAY.search(message):
        return (
            "No obvious giveaway scam signals found: the message says entry is free, "
            "no purchase or payment is necessary, and winners will be announced publicly. "
            "This does not verify the sender or the giveaway."
        )

    if identity_claim:
        claimed_name = celeb.group(0)
        if PERSONAL_FAVOR_REQUEST.search(message):
            return (
                "Unverified celebrity contact: the sender claims to be " + claimed_name +
                " and asks for personal help with an errand. This does not establish the sender’s identity; "
                "the message does not ask for money or gift cards."
            )
        return (
            "Unverified celebrity identity: the message claims the sender is " + claimed_name +
            ". The claim alone does not establish the sender’s identity or mean the message is a confirmed scam."
        )
    return None





def _celebrity_and_giveaway_flag(message):
    original = _phase_e_original_celebrity_flag(message)

    if original and original.startswith("Likely "):
        return original

    clauses = _phase_e_clauses(message)

    celebrity_claim = bool(re.search(
        r"\b(?:i am|i['’]m|i represent|we represent)\s+"
        r"(?:a\s+|an\s+|the\s+)?"
        r"(?:famous|well-known|celebrity)\s+"
        r"(?:actor|actress|musician|singer|performer|"
        r"artist|entertainer|personality)\b",
        message, re.IGNORECASE
    ))

    identity = CELEBRITY_IDENTITY_CLAIM.search(message)
    named = CELEBRITY_NAME.search(message)

    named_claim = bool(
        identity and named
        and 0 <= named.start() - identity.end() <= 45
    )

    celebrity_claim = celebrity_claim or named_claim

    for index, clause in enumerate(clauses):

        if _phase_e_protective(clause):
            continue

        if re.search(
            r"\b(?:for a different purchase|"
            r"for another service|unrelated matter)\b",
            clause, re.IGNORECASE
        ):
            continue

        context = " ".join(
            clauses[max(0, index - 2):index + 1]
        )

        giveaway = bool(re.search(
            r"\b(?:giveaway|prize|winnings|winner|won)\b",
            context, re.IGNORECASE
        ))

        prize_fee = bool(re.search(
            r"\b(?:pay|send|transfer|requires?|purchase|buy)\b"
            r"[^.!?;]{0,80}"
            r"\b(?:processing fee|advance fee|upfront fee|"
            r"tax payment|release fee|gift cards?)\b",
            clause, re.IGNORECASE
        ))

        sensitive = bool(re.search(
            r"\b(?:send|provide|share|submit|give|enter)\b"
            r"[^.!?;]{0,80}"
            r"\b(?:social security number|SSN|"
            r"bank account details|bank account number|"
            r"banking credentials|passport|(?:account\s+)?password)\b",
            clause, re.IGNORECASE
        ))

        if giveaway and (prize_fee or sensitive):
            details = []

            if prize_fee:
                details.append(
                    "it requests payment or a gift card "
                    "in connection with a prize"
                )

            if sensitive:
                details.append(
                    "it requests sensitive personal "
                    "or financial information"
                )

            label = (
                "Likely celebrity giveaway scam"
                if celebrity_claim
                else "Likely fraudulent giveaway"
            )

            return (
                label + ": " + "; ".join(details) +
                ". These are warning signs, not proof of "
                "the sender's identity. Verify the promotion "
                "independently through official channels."
            )

        if celebrity_claim:
            membership = bool(re.search(
                r"\b(?:pay|purchase|buy|requires?)\b"
                r"[^.!?;]{0,65}"
                r"\b(?:membership fee|fan membership|"
                r"membership payment)\b",
                clause, re.IGNORECASE
            ))

            money = bool(re.search(
                r"\b(?:send|transfer|lend|loan)\b"
                r"[^.!?;]{0,45}\b(?:money|funds|cash)\b",
                clause, re.IGNORECASE
            ))

            if membership or money:
                detail = (
                    "requests a membership payment"
                    if membership
                    else "requests money or funds"
                )

                return (
                    "Likely celebrity impersonation scam: "
                    "the sender claims celebrity identity "
                    "or representation and " + detail +
                    ". The identity and financial claim "
                    "are unverified."
                )

    if original:
        return original

    if celebrity_claim:
        return (
            "Unverified celebrity identity: the sender "
            "claims to be or represent a celebrity. "
            "The message does not establish their identity."
        )

    return None




def _legacy_check_message(message):
    romance_dating_flag = _romance_and_dating_flag(message)
    if romance_dating_flag:
        return romance_dating_flag

    recovery_law_flag = _recovery_and_law_enforcement_flag(message)
    if recovery_law_flag:
        return recovery_law_flag

    investment_flag = _investment_flag(message)
    if investment_flag:
        return investment_flag

    payment_flag = _payment_callback_flag(message)
    if payment_flag:
        return payment_flag

    account_flag = _account_reset_flag(message)
    if account_flag:
        return account_flag

    # Preserve the original verification-code behavior and wording.
    if _has_code_request(message):
        return (
            "Suspicious: the message asks you to share a verification code.\n"
            "Keep the code private. Verify the request through the organization's "
            "official app or a phone number you already trust."
        )

    celebrity_giveaway_flag = _celebrity_and_giveaway_flag(message)
    if celebrity_giveaway_flag:
        return celebrity_giveaway_flag

    if ACCOUNT_CONTEXT.search(message):
        return NO_ACCOUNT_LINK

    has_job_context = bool(JOB_CONTEXT.search(message))
    if not has_job_context:
        if PAYMENT_MENTION.search(message):
            return "No suspicious payment callback detected. This check can’t verify the sender or the transaction."
        return "No verification-code request detected. This check can't verify the sender."

    implausible_pay, daily_pay, monthly_pay, hours, limited_hours = _pay_signals(message)
    vague_match = VAGUE_DUTIES.search(message)
    sensitive = SENSITIVE_INFO.search(message)
    duties = re.search(r"\b(?:duties|responsibilities|tasks)\b", message, re.IGNORECASE)
    early_sensitive = bool(sensitive and (not duties or sensitive.start() < duties.start()))
    channel = CONTACT_PUSH.search(message)

    if implausible_pay and (vague_match or limited_hours) and (channel or early_sensitive):
        evidence = []
        for hours_detail in hours:
            evidence.append("it says “{}”".format(_stl008_escape_evidence(hours_detail)))
        if daily_pay:
            evidence.append("it offers “{}”".format("” and “".join(_stl008_escape_evidence(item) for item in daily_pay)))
        if monthly_pay:
            evidence.append("it also cites “{}”".format("” and “".join(_stl008_escape_evidence(item) for item in monthly_pay)))
        if vague_match:
            evidence.append("the work description is “{}”".format(_stl008_escape_evidence(vague_match.group(0))))
        if channel:
            channel_sentence = _sentence_containing(message, channel.start())
            evidence.append("it says “{}”".format(_stl008_escape_evidence(channel_sentence)))
        if early_sensitive:
            sensitive_text = sensitive.group(0)
            evidence.append("it mentions “{}” before the duties".format(_stl008_escape_evidence(sensitive_text)))

        explanation = "; ".join(evidence)
        risk_factors = ["the unusually high pay"]
        risk_factors.append("the short schedule" if limited_hours else "the vague duties")
        if channel:
            risk_factors.append("the move to another contact channel")
        if early_sensitive:
            risk_factors.append("the early sensitive-information mention")
        result = (
            "Likely job scam: " + explanation +
            ". Those details together—" + ", ".join(risk_factors[:-1]) +
            (" and " if len(risk_factors) > 1 else "") + risk_factors[-1] +
            "—are warning signs."
        )
        if re.search(r"social security(?: number)?(?: eligibility)?|SSN", message, re.IGNORECASE):
            number_request = re.search(
                r"\b(?:send|share|provide|text|submit|give|enter)\b[^.!?\n]{0,80}"
                r"\b(?:social security (?:number|no\.?)|SSN)\b"
                r"|\b(?:social security (?:number|no\.?)|SSN)\b[^.!?\n]{0,80}"
                r"\b(?:send|share|provide|text|submit|give|enter)\b",
                message,
                re.IGNORECASE,
            )
            if number_request:
                result += " It asks for a Social Security number."
            else:
                result += " It mentions Social Security eligibility; it does not ask you to send a Social Security number."
        return result

    if SPECIFIC_ROLE.search(message) and (JOB_ID.search(message) or HOURLY_PAY.search(message)):
        role = SPECIFIC_ROLE.search(message).group(0)
        job_id = JOB_ID.search(message)
        hourly = HOURLY_PAY.search(message)
        detail = f"a specific {role} opening"
        if job_id:
            detail += f" with {job_id.group(0)}"
        if hourly:
            detail += f" and stated hourly pay ({hourly.group(0)})"
        return (
            "No obvious job-scam signals found: the message gives " + detail +
            " and does not show the high-pay, vague-duty, channel-switch combination checked here. "
            "This is not proof that the recruiter is legitimate."
        )

    # A broad invitation without concrete role details is not enough to call a scam.
    if re.search(r"\b(?:recruiter|staffing|remote position|open to a remote)\b", message, re.IGNORECASE):
        return (
            "Recruiter unverified: the message is only a general recruiting opener; "
            "it does not provide enough role details to assess the opportunity."
        )

    return "No obvious job-scam signals found: this message does not match the specific high-pay, vague-duty pattern checked here. This is not proof that the recruiter is legitimate."


@dataclass(frozen=True)
class EvidenceSpan:
    """An observed message span with its evidence role and relation."""

    role: str
    text: str
    start: int
    end: int
    relation: str = ""


@dataclass(frozen=True)
class EvidenceLedger:
    """Ephemeral structured evidence; raw messages are never persisted."""

    observed_text: tuple = ()
    sender_claims: tuple = ()
    requested_actions: tuple = ()
    analytical_conclusions: tuple = ()
    verification_limits: tuple = ()


def _evidence_span(message, match, role, relation=""):
    if match is None:
        return None
    return EvidenceSpan(role, match.group(0), match.start(), match.end(), relation)


@dataclass(frozen=True)
class DetectionFinding:
    """One category's result, including its unchanged user-facing explanation."""

    category: str
    kind: str
    verdict: str
    priority: int
    covers: frozenset
    evidence_keys: frozenset


def _verification_code_flag(message):
    if _has_code_request(message):
        return (
            "Suspicious: the message asks you to share a verification code.\n"
            "Keep the code private. Verify the request through the organization's "
            "official app or a phone number you already trust."
        )
    return None


_EMPLOYMENT_CONTEXT_EXTENDED = re.compile(
    r"\b(?:job|employment|hiring|recruiter|recruitment|"
    r"remote position|interview|employer|employees?|"
    r"working from home|work from home|"
    r"application has been shortlisted)\b",
    re.IGNORECASE,
)

_EMPLOYMENT_DAILY_OFFER = re.compile(
    r"\b(?:earn|earning)\s+\$\s*(\d{1,6}(?:,\d{3})?)\s+"
    r"(?:every\s+day|daily|per\s+day|a\s+day)\b",
    re.IGNORECASE,
)

_EMPLOYMENT_SHORT_SCHEDULE = re.compile(
    r"\b(\d{1,2}|one|two|three|four|five|six|seven|"
    r"eight|nine|ten)\s+hours?\s+(?:per|a)\s+week\b",
    re.IGNORECASE,
)

_EMPLOYMENT_EXTERNAL_CONTACT = re.compile(
    r"\b(?:contact|message|text)\s+(?:me|us)\s+"
    r"(?:on|via|through)\s+(?:Telegram|WhatsApp|Signal)\b",
    re.IGNORECASE,
)

_EMPLOYMENT_UPFRONT_PAYMENT = re.compile(
    r"^\s*(?:please\s+)?(?:pay|send|transfer)\s+"
    r"(?:a\s+)?\$\s*\d{1,6}(?:,\d{3})?(?:\.\d{2})?"
    r"[^.!?\n]{0,100}",
    re.IGNORECASE,
)

_EMPLOYMENT_SENSITIVE_REQUEST = re.compile(
    r"^\s*(?:please\s+)?"
    r"(?:send|provide|share|submit|give|text)\s+"
    r"(?:me\s+|us\s+)?(?:your\s+)?"
    r"(?P<requested>[^.!?\n]{1,120}?)"
    r"\s+before\s+(?:we\s+discuss|discussing|"
    r"your\s+interview|the\s+interview)",
    re.IGNORECASE,
)

_EMPLOYMENT_SENSITIVE_TYPES = (
    (r"\b(?:social security number|SSN)\b",
     "Social Security number"),
    (r"\bbank (?:account(?: details)?|details)\b",
     "bank account details"),
    (r"\bpassport\b", "passport"),
    (r"\bidentity documents?\b", "identity documents"),
)


def _phase_f_original_job_flag(message):
    original_warning = _original_job_scam_flag(message)
    warnings = [original_warning] if original_warning else []

    if not _EMPLOYMENT_CONTEXT_EXTENDED.search(message):
        return original_warning

    # Additional compensation pattern requires multiple risk cues.
    offer = _EMPLOYMENT_DAILY_OFFER.search(message)
    schedule = _EMPLOYMENT_SHORT_SCHEDULE.search(message)
    contact = _EMPLOYMENT_EXTERNAL_CONTACT.search(message)

    written_numbers = {
        "one": 1, "two": 2, "three": 3, "four": 4,
        "five": 5, "six": 6, "seven": 7, "eight": 8,
        "nine": 9, "ten": 10,
    }

    if not original_warning and offer and schedule and contact:
        amount = int(offer.group(1).replace(",", ""))
        hours_text = schedule.group(1).lower()

        hours = (
            int(hours_text) if hours_text.isdigit()
            else written_numbers[hours_text]
        )

        no_experience = re.search(
            r"\bno experience (?:is\s+)?required\b",
            message,
            re.IGNORECASE,
        )

        if amount >= 750 and 0 < hours <= 10 and no_experience:
            warnings.append(
                "Likely job scam: the message offers “"
                + _stl008_escape_evidence(offer.group(0))
                + "” for “" + _stl008_escape_evidence(schedule.group(0))
                + "”, says no experience is required, and "
                "directs you to another messaging platform. "
                "These combined details are warning signs, "
                "not proof that the recruiter is fraudulent."
            )

    # Independent employment-payment requests.
    clauses = re.split(r";|\n|[.!?](?=\s|$)", message)

    payment_reasons = set()
    sensitive_types = set()

    for clause in clauses:
        payment = _EMPLOYMENT_UPFRONT_PAYMENT.search(clause)

        if payment:
            request = payment.group(0)

            if re.search(
                r"\bregistration\s+fee\b[^.!?]{0,60}"
                r"\bbefore\s+(?:starting|you\s+start)\b",
                request,
                re.IGNORECASE,
            ):
                payment_reasons.add(
                    "a registration fee before starting work"
                )

            if re.search(
                r"\bequipment\s+vendor\b[^.!?]{0,60}"
                r"\bbefore\s+(?:starting|you\s+start)\b",
                request,
                re.IGNORECASE,
            ):
                payment_reasons.add(
                    "a payment to an equipment vendor before starting work"
                )

            if re.search(
                r"\b(?:processing|application|interview)\s+fee\b"
                r"[^.!?]{0,60}\b(?:secure|schedule|obtain)\b"
                r"[^.!?]{0,30}\binterview\b",
                request,
                re.IGNORECASE,
            ):
                payment_reasons.add(
                    "an upfront fee to secure an interview"
                )

        sensitive = _EMPLOYMENT_SENSITIVE_REQUEST.search(clause)

        if sensitive:
            requested = sensitive.group("requested")

            for pattern, wording in _EMPLOYMENT_SENSITIVE_TYPES:
                if re.search(pattern, requested, re.IGNORECASE):
                    sensitive_types.add(wording)

    if payment_reasons:
        warnings.append(
            "Suspicious: employment-related upfront payment request. "
            "The message requests "
            + " and ".join(sorted(payment_reasons))
            + ". Verify the employer independently before paying. "
            "This does not establish the sender's identity."
        )

    if sensitive_types:
        warnings.append(
            "Suspicious: employment-related sensitive-information request. "
            "The message asks for "
            + " and ".join(sorted(sensitive_types))
            + " before an interview or discussion of job duties. "
            "Do not send sensitive information until you have independently "
            "verified the employer and the legitimate collection process."
        )

    return "\n\n".join(warnings) if warnings else None





_REMOTE_RECRUITMENT_PITCH = re.compile(
    r"\b(?:online|remote)\s+(?:job|work|roles?|positions?|openings?)\b"
    r"|\b(?:fully\s+online|work\s+from\s+home)\b",
    re.IGNORECASE,
)
_REPLY_TO_APPLY = re.compile(
    r"(?:^|[.!?;\n])\s*(?:please\s+)?reply\s+yes\s+"
    r"(?:to\s+apply|if\s+you(?:['’]d|\s+would)?\s+"
    r"(?:want|like)\s+to\s+apply)\b",
    re.IGNORECASE,
)
_RECRUITMENT_DETAILS = re.compile(
    r"\b(?:job\s+title|duties|responsibilities|"
    r"(?:job|posting|position)\s+(?:id|reference|number))\s*:",
    re.IGNORECASE,
)


def _has_high_pay_reply_recruitment(message):
    if not (
        _REMOTE_RECRUITMENT_PITCH.search(message)
        and re.search(r"\bflexible\s+(?:hours|schedule)\b", message, re.IGNORECASE)
        and _REPLY_TO_APPLY.search(message)
        and not _RECRUITMENT_DETAILS.search(message)
    ):
        return False

    return any(
        match.group(3).casefold() in ("day", "daily")
        and int((match.group(2) or match.group(1)).replace(",", "")) >= 750
        for match in PAY.finditer(message)
    )


def _job_scam_flag(message):
    original = _phase_f_original_job_flag(message)

    warnings = [original] if original else []
    existing = original.casefold() if original else ""

    if not existing.startswith("likely job scam:") and _has_high_pay_reply_recruitment(message):
        warnings.append(
            "Suspicious: high-pay recruitment text. The message advertises "
            "high daily pay for flexible online work and asks you to reply YES "
            "to apply. Verify the job through the employer’s official hiring "
            "channel before replying."
        )

    same_day_pay = re.search(
        r"\b(?:paid|pay(?:ment)?|pays|settled)\b[^.!?\n]{0,30}"
        r"\b(?:same[- ]day|right away each day|immediately each day)\b",
        message,
        re.IGNORECASE,
    )
    paid_trial = re.search(
        r"\b(?:collect|receive|earn|get)\s+(?:a\s+)?"
        r"\$\s*\d+(?:\.\d{2})?\s+(?:reward|bonus|incentive)\b"
        r"[^.!?\n]{0,90}\btrial\b",
        message,
        re.IGNORECASE,
    )
    text_to_apply = re.search(
        r"(?im)(?:^|(?<=[.!?\n]))\s*(?:please\s+)?text\s+"
        r"(?:JOB|APPLY|START)\s+to\s+"
        r"(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?"
        r"\d{3}[ .-]?\d{4}\b",
        message,
    )
    if JOB_CONTEXT.search(message) and same_day_pay and paid_trial and text_to_apply:
        warnings.append(
            "Suspicious: the job message combines same-day pay, a paid trial "
            "incentive, and a request to apply by texting a supplied number. "
            "Verify the role through the employer’s official hiring channel. "
            "This check cannot verify the recruiter."
        )


    clauses = _phase_e_clauses(message)
    fee_warning = False
    sensitive_types = set()

    for index, clause in enumerate(clauses):

        if _phase_e_protective(clause):
            continue

        if re.search(
            r"\b(?:never|do\s+not|don't|will\s+not)\s+"
            r"(?:ask|request|require)\b",
            clause, re.IGNORECASE
        ):
            continue

        if re.search(
            r"\b(?:for a different purchase|"
            r"for an unrelated purchase|"
            r"for an unrelated service)\b",
            clause, re.IGNORECASE
        ):
            continue

        context = " ".join(
            clauses[max(0, index - 2):index + 1]
        )

        if re.search(
            r"\b(?:for|before\s+starting)\s+"
            r"(?:a\s+|an\s+|the\s+)?"
            r"(?:cooking|art|fitness|music|dance|language)\s+"
            r"(?:class|course|workshop)\b",
            clause, re.IGNORECASE
        ):
            continue

        if not _EMPLOYMENT_CONTEXT_EXTENDED.search(context):

            next_clause = (
                clauses[index + 1]
                if index + 1 < len(clauses)
                else ""
            )

            linked_forward = bool(
                re.search(
                    r"\b(?:pay|send|transfer)\b[^.!?;]{0,60}"
                    r"\b(?:registration|application|recruitment)\s+fee\b"
                    r"[^.!?;]{0,60}\bbefore\s+(?:starting|you\s+start)\b",
                    clause, re.IGNORECASE
                )
                and _EMPLOYMENT_CONTEXT_EXTENDED.search(next_clause)
            )

            if not linked_forward:
                continue

        fee_request = re.search(
            r"\b(?:pay|send|transfer)\b[^.!?;]{0,50}"
            r"\b(?:registration|application|interview|"
            r"recruitment)\s+fee\b",
            clause, re.IGNORECASE
        )

        if fee_request:
            if re.search(
                r"\b(?:upfront|before starting|before the interview|"
                r"interview fee|recruitment fee|"
                r"job opportunity|before you start)\b",
                clause, re.IGNORECASE
            ):
                fee_warning = True

        interview_timing = (
            re.search(
                r"\bbefore\s+(?:your\s+|the\s+|a\s+)?"
                r"(?:job\s+)?interview\b",
                clause, re.IGNORECASE
            )
            or re.search(
                r"\bbefore\s+(?:discussing|we discuss)\b",
                clause, re.IGNORECASE
            )
        )

        information_request = re.search(
            r"\b(?:send|provide|share|submit|give|text)\b"
            r"(?P<requested>[^.!?;]{1,120})",
            clause, re.IGNORECASE
        )

        if interview_timing and information_request:
            requested = information_request.group("requested")

            for pattern, wording in _EMPLOYMENT_SENSITIVE_TYPES:
                if re.search(pattern, requested, re.IGNORECASE):
                    sensitive_types.add(wording)

    if (
        fee_warning
        and "employment-related upfront payment request."
        not in existing
    ):
        warnings.append(
            "Suspicious: employment-related upfront payment request. "
            "The message requests a fee in connection with a job "
            "or interview. Verify the employer independently "
            "before paying."
        )

    if (
        sensitive_types
        and "employment-related sensitive-information request."
        not in existing
    ):
        warnings.append(
            "Suspicious: employment-related sensitive-information request. "
            "The message asks for "
            + " and ".join(sorted(sensitive_types))
            + " before an interview or discussion of job duties. "
            "Verify the employer and the legitimate collection "
            "process before sharing sensitive information."
        )

    return "\n\n".join(warnings) if warnings else None




_RECRUITMENT_TEXT_CALLBACK = re.compile(
    r"(?:^|(?<=[.!?\n]))[^\S\n]*(?:please\s+)?text\s+"
    r'["“][^"”\n]{1,40}["”]\s+to[^\S\n]+'
    r"(?:" + PHONE_NUMBER.pattern + "|" + PHONE_PLACEHOLDER.pattern + ")",
    re.IGNORECASE,
)


def _original_job_scam_flag(message):
    if not JOB_CONTEXT.search(message):
        return None

    implausible_pay, daily_pay, monthly_pay, hours, limited_hours = _pay_signals(message)
    vague_match = VAGUE_DUTIES.search(message)
    sensitive = SENSITIVE_INFO.search(message)
    duties = re.search(r"\b(?:duties|responsibilities|tasks)\b", message, re.IGNORECASE)
    early_sensitive = bool(sensitive and (not duties or sensitive.start() < duties.start()))
    channel = CONTACT_PUSH.search(message)
    text_callback = (
        limited_hours and daily_pay and monthly_pay
        and _RECRUITMENT_TEXT_CALLBACK.search(message)
    )

    if not (implausible_pay and (vague_match or limited_hours) and (channel or text_callback or early_sensitive)):
        return None

    evidence = []
    for hours_detail in hours:
        evidence.append("it says “{}”".format(_stl008_escape_evidence(hours_detail)))
    if daily_pay:
        evidence.append("it offers “{}”".format("” and “".join(_stl008_escape_evidence(item) for item in daily_pay)))
    if monthly_pay:
        evidence.append("it also cites “{}”".format("” and “".join(_stl008_escape_evidence(item) for item in monthly_pay)))
    if vague_match:
        evidence.append("the work description is “{}”".format(_stl008_escape_evidence(vague_match.group(0))))
    if channel:
        channel_sentence = _sentence_containing(message, channel.start())
        evidence.append("it says “{}”".format(_stl008_escape_evidence(channel_sentence)))
    elif text_callback:
        evidence.append("it asks you to text a supplied number for details")
    if early_sensitive:
        evidence.append("it mentions “{}” before the duties".format(_stl008_escape_evidence(sensitive.group(0))))

    risk_factors = ["the unusually high pay"]
    risk_factors.append("the short schedule" if limited_hours else "the vague duties")
    if channel or text_callback:
        risk_factors.append("the move to another contact channel")
    if early_sensitive:
        risk_factors.append("the early sensitive-information mention")
    result = (
        "Likely job scam: " + "; ".join(evidence) +
        ". Those details together—" + ", ".join(risk_factors[:-1]) +
        (" and " if len(risk_factors) > 1 else "") + risk_factors[-1] +
        "—are warning signs."
    )

    if text_callback:
        result += " Verify the job through the employer’s official hiring channel."

    if re.search(r"social security(?: number)?(?: eligibility)?|SSN", message, re.IGNORECASE):
        number_request = re.search(
            r"\b(?:send|share|provide|text|submit|give|enter)\b[^.!?\n]{0,80}"
            r"\b(?:social security (?:number|no\.?)|SSN)\b"
            r"|\b(?:social security (?:number|no\.?)|SSN)\b[^.!?\n]{0,80}"
            r"\b(?:send|share|provide|text|submit|give|enter)\b",
            message,
            re.IGNORECASE,
        )
        if number_request:
            result += " It asks for a Social Security number."
        else:
            result += " It mentions Social Security eligibility; it does not ask you to send a Social Security number."
    return result


def _phase_e_original_finding_kind(verdict):
    lowered = verdict.casefold()
    if lowered.startswith(("likely ", "suspicious:", "suspicious emergency financial request:")):
        return "warning"
    if lowered.startswith(("unverified ", "recruiter unverified:")):
        return "unverified"
    return "neutral"





def _finding_kind(verdict):
    if verdict:
        lowered = verdict.casefold()

        if lowered.startswith((
            "suspicious romance-related financial request:",
            "likely celebrity impersonation scam:",
            "unverified refinancing offer:",
            "unverified stock-tip promotion:"
        )):
            return "warning"

    return _phase_e_original_finding_kind(verdict)




def _phase_d_original_investment_evidence_keys(message):
    keys = set()
    if INVESTMENT_PROFIT_PROMISE.search(message):
        keys.add("investment_profit_promise")
    if INVESTMENT_UPFRONT_FEE.search(message):
        keys.add("investment_upfront_fee")
    if INVESTMENT_URGENCY.search(message):
        keys.add("investment_urgency")
    if INVESTMENT_DEPOSIT_REQUEST.search(message):
        keys.add("investment_deposit_request")
    if (
        WITHDRAWAL_RELEASE_PAYMENT.search(message)
        and SEPARATE_PAYMENT.search(message)
        and INVESTMENT_WITHDRAWAL_CONTEXT.search(message)
        and re.search(r"\b(?:send|pay|transfer|payment|fee|tax)\b", message, re.IGNORECASE)
    ):
        keys.add("investment_withdrawal_release_payment")
    return frozenset(keys)





def _investment_evidence_keys(message):
    keys = set(_phase_d_original_investment_evidence_keys(message))

    if _phase_d_guaranteed_investment(message):
        keys.add("investment_guaranteed_returns")

    if _phase_d_withdrawal_payment(message):
        keys.add("investment_withdrawal_release_payment")

    return frozenset(keys)




def _make_finding(category, verdict, priority, message):
    if not verdict:
        return None
    covers = {category}
    evidence_keys = frozenset()
    lowered = verdict.casefold()
    if lowered.startswith("likely romance-related financial manipulation and investment scam:"):
        covers.update(("romance", "investment"))
        evidence_keys = frozenset(("investment_profit_promise", "investment_deposit_request"))
    elif lowered.startswith("likely law enforcement impersonation and recovery scam:"):
        covers.update(("law_enforcement", "recovery"))
    elif category == "investment":
        evidence_keys = _investment_evidence_keys(message)
    return DetectionFinding(
        category=category,
        kind=_finding_kind(verdict),
        verdict=verdict,
        priority=priority,
        covers=frozenset(covers),
        evidence_keys=evidence_keys,
    )




def _phase_f_celebrity_findings(message):
    boundary = re.search(
        r"(?:^|(?<=[.!?;\n]))\s*"
        r"(?:a\s+|the\s+)?separate\s+"
        r"(?:giveaway|celebrity offer)\b",
        message,
        re.IGNORECASE
    )

    if boundary and boundary.start() > 0:
        first = message[:boundary.start()].strip()
        second = message[boundary.start():].strip()

        first_verdict = _celebrity_and_giveaway_flag(first)
        second_verdict = _celebrity_and_giveaway_flag(second)

        return (
            ("celebrity_giveaway", first_verdict, 70),
            ("independent_celebrity_giveaway", second_verdict, 71),
        )

    return (
        ("celebrity_giveaway",
         _celebrity_and_giveaway_flag(message), 70),
    )


_INVOICE_BANK_REDIRECTION = re.compile(
    r"(?:^|[.!?;\n])\s*(?:please\s+)?"
    r"(?:pay|send|wire|transfer|remit)\b[^.!?;\n]{0,120}?"
    r"\b(?:to|using)\s+(?:(?:the|our|a)\s+)?"
    r"(?:new|updated|replacement|different)\s+"
    r"(?:bank\s+(?:account(?:\s+details)?|details)|"
    r"payment\s+instructions|routing\s+(?:details|number))\b",
    re.IGNORECASE,
)
_INVOICE_CONTEXT = re.compile(r"\binvoices?\b", re.IGNORECASE)


def _invoice_bank_redirection_flag(message):
    if _INVOICE_CONTEXT.search(message) and _INVOICE_BANK_REDIRECTION.search(message):
        return (
            "Likely invoice payment redirection scam: the message mentions "
            "an invoice and asks for payment using changed banking or payment "
            "details. Verify the invoice and the change directly with the vendor "
            "using contact information you already trust before sending money."
        )
    return None


_REFINANCING_EXISTING_DEBT = re.compile(
    r"\b(?:in repayment|(?:currently\s+)?repaying|"
    r"making repayments)\s+(?:with|to)\s+"
    r"(?:another|a different|your current|an existing)\s+"
    r"(?:provider|lender)\b",
    re.IGNORECASE,
)
_REFINANCING_CREDIT_OFFER = re.compile(
    r"\b(?:restructure|refinance|consolidate)\b"
    r"[^.!?;\n]{0,80}\b(?:line of credit|credit line)\b",
    re.IGNORECASE,
)
_REFINANCING_AMOUNT_PROMPT = re.compile(
    r"\b(?:what\s+(?:loan\s+|borrowing\s+)?amount\s+"
    r"(?:would work|(?:do|would) you (?:need|want|like))"
    r"|how much\s+(?:do|would) you\s+(?:need|want|like)\s+to borrow)\b",
    re.IGNORECASE,
)


def _refinancing_offer_flag(message):
    """Flag the combination observed in unsolicited refinancing pitches."""
    if (
        _REFINANCING_EXISTING_DEBT.search(message)
        and _REFINANCING_CREDIT_OFFER.search(message)
        and _REFINANCING_AMOUNT_PROMPT.search(message)
    ):
        return (
            "Unverified refinancing offer: the message claims you are repaying "
            "another provider, proposes restructuring with a line of credit, "
            "and asks how much you want to borrow. Verify the lender and terms "
            "through an independently sourced contact before replying or "
            "sharing financial information."
        )
    return None


_STOCK_TIP_REPLY_PROMOTION = re.compile(
    r"\b(?:one|a)\s+(?:promising\s+)?stock\b"
    r"[^.!?;\n]{0,120}\b(?:estimated|projected|potential)\s+"
    r"(?:rebound|gain|upside)\s+(?:of\s+)?\d{1,3}(?:\.\d+)?\s*%"
    r"\s*(?:[.!;]\s*)?(?:please\s+)?(?:reply|text)\s+yes\s+"
    r"(?:for\s+(?:the\s+)?(?:stock\s+)?pick|"
    r"to\s+(?:get|receive)\s+(?:it|the\s+(?:stock\s+)?pick))\b",
    re.IGNORECASE,
)


def _stock_tip_promotion_flag(message):
    if _STOCK_TIP_REPLY_PROMOTION.search(message):
        return (
            "Unverified stock-tip promotion: the message advertises a projected "
            "percentage gain for an unnamed stock and asks you to reply to "
            "get the pick. Verify the sender independently before engaging "
            "and research any investment through sources you already trust."
        )
    return None


_INVOICE_CHARGE_NOTICE = re.compile(
    r"\b(?:invoice|receipt)\b[^;\n]{0,180}"
    r"\b(?:was charged|has been charged|renewed for|"
    r"charged to your card)\s+\$\s*\d"
    r"|\b(?:your|the)\s+[^.!?;\n]{0,90}\b(?:plan|subscription|membership)"
    r"\s+renewed\s+for\s+\$\s*\d",
    re.IGNORECASE,
)
_INVOICE_REFUND_CALLBACK = re.compile(
    r"(?:^|[.!?;\n])\s*(?:"
    r"if\s+you\s+(?:did not|didn['’]t)\s+authori[sz]e\s+"
    r"(?:this|the)\s+(?:payment|charge|transaction)[, ]+"
    r"|to\s+(?:cancel(?:\s+the\s+renewal)?|request a refund)"
    r"(?:\s+(?:or|and)\s+request a refund)?[,]?\s+"
    r")(?:please\s+)?call\s+(?:us\s+)?(?:immediately\s+)?"
    r"(?:at\s+)?",
    re.IGNORECASE,
)


def _invoice_refund_callback_flag(message):
    notice = _INVOICE_CHARGE_NOTICE.search(message)
    if not notice:
        return None

    for callback in _INVOICE_REFUND_CALLBACK.finditer(message, notice.end()):
        if PHONE_NUMBER.match(message, callback.end()) or PHONE_PLACEHOLDER.match(
            message, callback.end()
        ):
            return (
                "Suspicious: invoice callback request. The message claims "
                "a charge or renewal and directs you to call a supplied number "
                "about authorization, cancellation, or a refund. Check the "
                "charge in your account and contact the provider through a "
                "number you already trust."
            )
    return None


_MARKETPLACE_OVERPAYMENT = re.compile(
    r"\b(?:overpaid|paid\s+too\s+much)\b[^.!?;\n]{0,90}"
    r"\b(?:item|listing|order|purchase|marketplace)\b",
    re.IGNORECASE,
)
_OVERPAYMENT_FOR_ITEM = re.compile(
    r"\boverpaid\s+you\s+by\s+\$\s*[\d,]+(?:\.\d{2})?"
    r"\s+for\s+(?:the|your)\s+[^.!?;\n]{1,60}",
    re.IGNORECASE,
)
_OVERPAYMENT_PICKUP = re.compile(
    r"[^\S\n]+before\s+(?:pickup|pick[ -]up|collection)\b",
    re.IGNORECASE,
)
_OVERPAYMENT_OFF_PLATFORM_REFUND = re.compile(
    r"(?:^|[.!?;\n])\s*(?:please\s+)?"
    r"(?:send|transfer|refund|return)\s+(?:me\s+)?(?:the\s+)?"
    r"(?:difference|extra(?:\s+money)?|overpayment)\b"
    r"[^.!?;\n]{0,65}\b(?:bank transfer|wire transfer|"
    r"zelle|venmo|cash\s*app|gift cards?)\b",
    re.IGNORECASE,
)


def _marketplace_overpayment_flag(message):
    claim = _MARKETPLACE_OVERPAYMENT.search(message)
    item_claim = _OVERPAYMENT_FOR_ITEM.search(message) if not claim else None
    overpayment = claim or item_claim
    if not overpayment:
        return None

    refund = _OVERPAYMENT_OFF_PLATFORM_REFUND.search(
        message, overpayment.end(), overpayment.end() + 180
    )
    if refund and (claim or _OVERPAYMENT_PICKUP.match(message, refund.end())):
        return (
            "Suspicious: marketplace overpayment request. The sender claims "
            "to have overpaid for an item and asks for the difference through "
            "a separate payment method. Verify the original payment in the "
            "marketplace and use its official refund process."
        )
    return None


_FAMILY_GREETING = re.compile(
    r"^\s*(?:hi|hey|hello)\s*[,]?\s+(?:mom|mum|dad|"
    r"mama|papa|grandma|grandpa)\b",
    re.IGNORECASE,
)
_FAMILY_NEW_NUMBER = re.compile(
    r"\b(?:this is|it['’]s|i (?:have|got))\s+(?:my|a)\s+new\s+"
    r"(?:phone\s+)?number\b",
    re.IGNORECASE,
)
_FAMILY_MONEY_REQUEST = re.compile(
    r"(?:^|[.!?;\n])\s*(?:(?:can|could|would)\s+you\s+)?"
    r"(?:please\s+)?(?:send|transfer|wire)\s+(?:me\s+)?"
    r"(?:\$\s*\d|(?:some\s+)?(?:money|cash|funds)\b)",
    re.IGNORECASE,
)


def _family_new_number_flag(message):
    greeting = _FAMILY_GREETING.match(message)
    if not greeting:
        return None

    new_number = _FAMILY_NEW_NUMBER.search(
        message, greeting.end(), greeting.end() + 120
    )
    if new_number and _FAMILY_MONEY_REQUEST.search(
        message, new_number.end(), new_number.end() + 240
    ):
        return (
            "Suspicious: possible family impersonation. The message addresses "
            "you as a family member, claims a new number, and asks for money. "
            "Call the person on their usual number or verify through another "
            "trusted contact before sending anything."
        )
    return None


_DEVICE_INFECTION_ALERT = re.compile(
    r"\b(?:your|this)\s+(?:computer|device|pc|mac)\s+"
    r"(?:is infected|has been infected|has (?:a virus|malware))\b",
    re.IGNORECASE,
)
_URGENT_TECH_SUPPORT_CALL = re.compile(
    r"(?:^|[.!?:;\n])\s*(?:please\s+)?call\s+"
    r"(?:(?:technical|tech|customer|microsoft|apple)\s+)?support\s+"
    r"(?:immediately|now|right away)\s+(?:at\s+)?"
    r"(?P<number>" + PHONE_NUMBER.pattern + "|" + PHONE_PLACEHOLDER.pattern + ")",
    re.IGNORECASE,
)


def _tech_support_popup_flag(message):
    infection = _DEVICE_INFECTION_ALERT.search(message)
    if infection:
        callback = _URGENT_TECH_SUPPORT_CALL.search(
            message, infection.end(), infection.end() + 200
        )
        if callback and _has_supplied_number(callback.group("number")):
            return (
                "Suspicious: tech-support callback alert. The message claims "
                "your device is infected and urges you to call a supplied "
                "support number. Close the alert and check your device using "
                "your security software or the vendor’s official support channel."
            )
    return None


_QR_DESTINATION = re.compile(
    r"^\s*QR\s+(?:code\s+)?(?:destination|URL)\s*:\s*(https?://[^\s<>]+)",
    re.IGNORECASE | re.MULTILINE,
)
_EXPECTED_WEBSITE = re.compile(
    r"^\s*Expected\s+(?:website|URL)\s*:\s*(https?://[^\s<>]+)",
    re.IGNORECASE | re.MULTILINE,
)


def _qr_destination_flag(message):
    destination = _QR_DESTINATION.search(message)
    expected = _EXPECTED_WEBSITE.search(message)
    if not destination or not expected:
        return None

    try:
        destination_host = urlsplit(destination.group(1)).hostname
        expected_host = urlsplit(expected.group(1)).hostname
    except ValueError:
        return None
    if not destination_host or not expected_host:
        return None

    destination_host = destination_host.rstrip(".").casefold()
    expected_host = expected_host.rstrip(".").casefold()
    if not destination_host or not expected_host:
        return None

    if destination_host == expected_host or destination_host.endswith("." + expected_host):
        return None
    return (
        "Suspicious: QR destination mismatch. The pasted QR destination "
        "uses a different website from the expected address you provided. "
        "Go directly to the organization’s official website before entering "
        "information or paying."
    )


def _collect_findings(message):
    """Run every warning-capable category before choosing any fallback."""
    investment_verdict = _investment_flag(message)
    raw_results = (
        ("romance", _romance_and_dating_flag(message, investment_verdict), 10),
        ("recovery_law", _recovery_and_law_enforcement_flag(message), 20),
        ("investment", investment_verdict, 30),
        ("payment_callback",
         _payment_callback_flag(message) or _invoice_refund_callback_flag(message), 40),
        ("marketplace_overpayment", _marketplace_overpayment_flag(message), 44),
        ("family_new_number", _family_new_number_flag(message), 48),
        ("invoice_bank_redirection", _invoice_bank_redirection_flag(message), 45),
        ("refinancing_offer", _refinancing_offer_flag(message), 46),
        ("stock_tip_promotion", _stock_tip_promotion_flag(message), 47),
        ("account_reset", _account_reset_flag(message), 50),
        ("delivery_address_link", _delivery_address_link_flag(message), 55),
        ("tech_support_popup", _tech_support_popup_flag(message), 56),
        ("qr_destination", _qr_destination_flag(message), 57),
        ("verification_code", _verification_code_flag(message), 60),
        *_phase_f_celebrity_findings(message),
        ("job_scam", _job_scam_flag(message), 80),
    )
    findings = [
        finding
        for category, verdict, priority in raw_results
        if (finding := _make_finding(category, verdict, priority, message)) is not None
    ]
    if ACCOUNT_CONTEXT.search(message):
        findings.append(_make_finding("account_context", NO_ACCOUNT_LINK, 75, message))
    return sorted(findings, key=lambda finding: finding.priority)


def _deduplicate_warnings(findings):
    warnings = [finding for finding in findings if finding.kind == "warning"]
    result = []
    seen_verdicts = set()
    for finding in warnings:
        key = finding.verdict.casefold()
        if key in seen_verdicts:
            continue
        seen_verdicts.add(key)

        covering = next(
            (prior for prior in result if finding.category in prior.covers and prior.category != finding.category),
            None,
        )
        if covering is not None:
            additional = finding.evidence_keys - covering.evidence_keys
            if not additional:
                continue
            label, separator, body = finding.verdict.partition(": ")
            if separator:
                finding = DetectionFinding(
                    category=finding.category + "_additional_evidence",
                    kind=finding.kind,
                    verdict="Additional investment evidence: " + body,
                    priority=finding.priority,
                    covers=finding.covers,
                    evidence_keys=finding.evidence_keys,
                )
        result.append(finding)
    return result


MAX_INPUT_CHARS = 16384
OVERSIZED_INPUT = (
    "Message not analyzed: input exceeds the maximum "
    "supported length of 16,384 characters. "
    "Please submit a shorter message."
)


_UNICODE_WIDTH_MAP = {
    code: chr(code - 0xFEE0)
    for code in range(0xFF01, 0xFF5F)
}

_UNICODE_SPACE_MAP = {
    code: " "
    for code in (
        0x00A0, 0x1680, *range(0x2000, 0x200B),
        0x202F, 0x205F, 0x3000
    )
}

_UNICODE_TRANSLATION = {
    **_UNICODE_WIDTH_MAP,
    **_UNICODE_SPACE_MAP,
}

_SELECTED_INVISIBLES = "\u00ad\u200b\u200c\u200d\ufeff"

_LOOKALIKE_MAP = str.maketrans({
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0456": "i",
    "\u0410": "A",
    "\u0415": "E",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0425": "X",
    "\u0406": "I",
})

_SUPPORTED_SECURITY_WORDS = frozenset({
    "verification", "verify", "code", "security",
    "password", "send", "share", "provide", "reply",
    "text", "account", "payment", "charge", "refund",
    "reset", "investment", "deposit", "withdrawal",
    "recovery", "processing", "fee", "prize",
    "giveaway", "identity", "job", "salary",
    "profit", "profits", "transfer", "urgent",
    "shipping", "delivery", "cancel", "freeze",
    "otp", "mfa", "authentication", "passcode",
    "tell", "give",
})

_UNICODE_TOKEN = re.compile(
    r"(?<!\w)[A-Za-z\u0400-\u04ff"
    r"\u00ad\u200b\u200c\u200d\ufeff]+(?!\w)"
)


def _normalize_security_text(message):
    """Create a conservative detection view, not original evidence."""
    translated = message.translate(_UNICODE_TRANSLATION)

    def normalize_token(match):
        token = match.group(0)

        if not any(
            c.isascii() and c.isalpha() for c in token
        ):
            return token

        candidate = "".join(
            c for c in token
            if c not in _SELECTED_INVISIBLES
        ).translate(_LOOKALIKE_MAP)

        if (
            candidate.isascii()
            and candidate.lower() in _SUPPORTED_SECURITY_WORDS
        ):
            return candidate

        return token

    return _UNICODE_TOKEN.sub(normalize_token, translated)


def _has_visible_content(message):
    import unicodedata

    return any(
        not c.isspace()
        and unicodedata.category(c) != "Cf"
        for c in message
    )


def _validate_input(message):
    if not isinstance(message, str):
        raise TypeError("Message must be a text string.")
    if len(message) > MAX_INPUT_CHARS:
        raise ValueError(OVERSIZED_INPUT)
    if not _has_visible_content(message):
        raise ValueError("No message entered.")



DELIVERY_PAYMENT_CONTEXT = re.compile(
    r"\bredelivery\s+fee\b|"
    r"\b(?:package|parcel|shipment|delivery)\b[^.!?\n]{0,70}"
    r"\b(?:[Cc]ouldn['’]t be delivered|could not be delivered|"
    r"failed|unsuccessful|returned|on hold)\b",
    re.IGNORECASE,
)
LINKED_CARD_REQUEST = re.compile(
    r"(?:^|(?<=[.!?\n;])|(?<=\band)\s+)\s*(?:please\s+)?"
    r"(?:enter|submit|provide|update)\s+(?:(?:your|the)\s+)?"
    r"(?:(?:credit|debit|payment)\s+)?card\s+(?:details|number|information)"
    r"\s+(?:at|on|via|using|through)\s+"
    r"(?:https?://[^\s<>]+|"
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b|"
    r"(?:this|the|a|provided|following)\s+link\b)",
    re.IGNORECASE,
)


_LINKED_DELIVERY_ADDRESS_REQUEST = re.compile(
    r"(?:^|[.!?;\n])\s*(?:please\s+)?"
    r"(?:update|confirm|correct|verify)\s+(?:your\s+|the\s+)?"
    r"(?:(?:shipping|delivery|mailing)\s+)?address\s+"
    r"(?:(?:at|on|via|using|through)\s+|here[ \t]*:[ \t]*)",
    re.IGNORECASE,
)


def _delivery_address_link_flag(message):
    problem = DELIVERY_PAYMENT_CONTEXT.search(message)
    if not problem:
        return None

    for request in _LINKED_DELIVERY_ADDRESS_REQUEST.finditer(
        message, problem.end(), problem.end() + 240
    ):
        if ACCOUNT_LINK.match(message, request.end()):
            return (
                "Suspicious: delivery address update link. The message claims "
                "a delivery problem and asks you to update or verify your "
                "address through a supplied link. Check the shipment directly "
                "in the carrier’s official app or website before entering "
                "any information."
            )
    return None


def _stl007_general_fallback(message, legacy):
    """Add conservative general warnings without replacing specialized warnings."""

    if _finding_kind(legacy) != "neutral":
        return legacy

    gift_card_request = False

    gift_clauses = re.finditer(
        r"(?:^|(?<=[.!?\n]))\s*(?:please\s+)?"
        r"(?:send|pay|purchase|buy)\b"
        r"[^.!?\n]{0,100}\bgift\s*cards?\b"
        r"[^.!?\n]{0,150}",
        message,
        re.IGNORECASE,
    )

    for gift_clause in gift_clauses:
        clause = gift_clause.group(0)

        gift_risk_context = re.search(
            r"(?:^|[,;]|\band\b|\bthen\b)\s*"
            r"(?:please\s+)?"
            r"(?:send|share|provide|text|give)\s+"
            r"(?:me\s+|us\s+)?(?:the\s+)?"
            r"(?:gift\s*card\s+)?(?:codes?|numbers?)\b"
            r"|\b(?:do\s+not|don't|never)\s+tell\s+anyone\b"
            r"|\bkeep\s+(?:this|it)\s+(?:secret|confidential)\b"
            r"|\b(?:pay|settle|cover)\b[^.!?\n]{0,60}"
            r"\b(?:debt|invoice|balance|fee|fine|bill|payment)\b"
            r"|\b(?:debt|invoice|balance|fee|fine|bill|payment)\b"
            r"[^.!?\n]{0,60}\bgift\s*cards?\b",
            clause,
            re.IGNORECASE,
        )

        if gift_risk_context:
            gift_card_request = True
            break

    crypto_payment = re.search(
        r"(?:^|(?<=[.!?\n]))\s*(?:please\s+)?"
        r"(?:pay|settle)\b[^.!?\n]{0,100}"
        r"\b(?:using|with|in|via)\s+"
        r"(?:cryptocurrency|bitcoin|crypto|usdt|ethereum)\b",
        message,
        re.IGNORECASE,
    )

    coercive_pressure = re.search(
        r"(?:^|(?<=[.!?\n]))\s*(?:please\s+)?"
        r"(?:you\s+must\s+act|act\s+now|act)"
        r"\s*(?:immediately|now)?\s+"
        r"or\s+(?:else\b|face\s+(?:serious\s+)?consequences\b)",
        message,
        re.IGNORECASE,
    )

    if gift_card_request:
        return (
            "Suspicious: the message contains a gift-card request. "
            "Verify the purpose and sender independently before purchasing "
            "or transferring gift cards or sharing their codes. "
            "This indicator alone does not establish fraud."
        )

    if crypto_payment:
        return (
            "Suspicious: the message requests payment using cryptocurrency. "
            "Verify the payment obligation and recipient independently "
            "before transferring funds. "
            "This indicator alone does not establish fraud."
        )

    if coercive_pressure:
        return (
            "Suspicious: the message combines pressure to act "
            "with threatened consequences. "
            "Verify the claim independently before taking action. "
            "The message alone does not establish fraud."
        )

    if DELIVERY_PAYMENT_CONTEXT.search(message) and LINKED_CARD_REQUEST.search(message):
        return (
            "Suspicious: the message describes a delivery problem or redelivery fee "
            "and asks you to enter payment card information through a link. "
            "Verify the delivery independently through the carrier. "
            "This check cannot verify the sender."
        )

    if legacy.startswith("No verification-code request detected"):
        return (
            legacy + "\n"
            "General assessment: no clear scam pattern was identified "
            "by the checks performed. "
            "This does not establish that the message is legitimate."
        )

    return legacy



def _stl008_escape_character(char):
    value = ord(char)

    if value <= 0xff:
        return "\\x" + format(value, "02x")

    if value <= 0xffff:
        return "\\u" + format(value, "04x")

    return "\\U" + format(value, "08x")


def _stl008_escape_evidence(text):
    """Represent unsafe evidence characters without changing the input."""
    import unicodedata

    result = []

    for char in text:
        category = unicodedata.category(char)

        if char == "\\":
            result.append("\\\\")
        elif (
            category in ("Cc", "Cf", "Cs", "Zl", "Zp")
            or char in ("\u201c", "\u201d")
        ):
            result.append(_stl008_escape_character(char))
        else:
            result.append(char)

    return "".join(result)


def _stl008_sanitize_output(text):
    """Preserve trusted line breaks while escaping remaining controls."""
    import unicodedata

    return "".join(
        _stl008_escape_character(char)
        if (
            char != "\n"
            and unicodedata.category(char)
            in ("Cc", "Cf", "Cs", "Zl", "Zp")
        )
        else char
        for char in text
    )


def _stl008_check_message_raw(message):
    _validate_input(message)
    findings = _collect_findings(message)
    warnings = _deduplicate_warnings(findings)

    normalized = _normalize_security_text(message)

    if normalized != message:
        normalized_warnings = _deduplicate_warnings(
            _collect_findings(normalized)
        )

        seen = {
            _normalize_security_text(finding.verdict).casefold()
            for finding in warnings
        }

        additional = []

        for finding in normalized_warnings:
            key = finding.verdict.casefold()

            if key not in seen:
                additional.append(finding.verdict)
                seen.add(key)

        if additional:
            sections = [finding.verdict for finding in warnings]
            sections.append(
                "Unicode-normalized analysis "
                "(quotations in this section are normalized, "
                "not verbatim original text):"
            )
            sections.extend(additional)
            return "\n\n".join(sections)

    if warnings:
        # A single finding retains its exact legacy wording; multiple findings
        # remain one deterministic plain-text Telegram response.
        return warnings[0].verdict if len(warnings) == 1 else "\n".join(
            finding.verdict for finding in warnings
        )

    # This legacy path is now a fallback only: no neutral/unverified result can
    # preempt any warning found by the independent detector pass.
    legacy = _legacy_check_message(message)
    return _stl007_general_fallback(message, legacy)


def check_message(message):
    return _stl008_sanitize_output(
        _stl008_check_message_raw(message)
    )


def _describe_return_path(headers, sender):
    fields = headers.get_all("Return-Path", [])
    if not fields:
        return "Return-Path: Not present."
    if len(fields) == 1:
        value = str(fields[0]).strip()
        if value == "<>":
            return "Return-Path: Empty bounce address. No bounce domain is listed."
        if value.startswith("<") and value.endswith(">"):
            mailbox = headers.policy.header_factory("From", value)
            if not mailbox.defects and len(mailbox.addresses) == 1:
                address = mailbox.addresses[0]
                if address.username and address.domain:
                    domain = address.domain.lower()
                    result = f"Return-Path bounce domain: {domain}"
                    if sender and domain.casefold() != sender.domain.casefold():
                        result += (
                            "\nReturn-Path uses a different domain from From. "
                            "A legitimate mailing service can handle bounces on another domain."
                        )
                    return result
    return "Return-Path: Could not identify a single valid bounce address."


def check_email_headers(message):
    """Compare addresses declared in a pasted header block."""
    from email import policy
    from email.parser import HeaderParser

    headers = HeaderParser(policy=policy.default).parsestr(message)
    result = ["Email header check"]
    if headers.defects:
        result.append("The header block is incomplete or malformed. Copy the original headers and retry.")
    else:
        addresses = {}
        for name in ("From", "Reply-To"):
            fields = headers.get_all(name, [])
            if not fields:
                result.append(f"{name}: Not present.")
                continue

            field = fields[0]
            if len(fields) != 1 or field.defects or len(field.addresses) != 1:
                result.append(f"{name}: Could not identify a single valid address.")
                continue

            address = field.addresses[0]
            if not address.username or not address.domain:
                result.append(f"{name}: Could not identify a single valid address.")
                continue

            addresses[name] = address
            result.append(f"{name} address domain: {address.domain.lower()}")

        if "From" in addresses and "Reply-To" in addresses:
            sender = addresses["From"]
            reply = addresses["Reply-To"]
            if sender.domain.casefold() != reply.domain.casefold():
                result.append(
                    "Reply-To uses a different domain from From. A reply would be directed "
                    "to the Reply-To address. Mailing services can do this legitimately. "
                    "If you did not expect the destination, verify it through a channel you already trust."
                )
            elif sender.username != reply.username:
                result.append("Reply-To lists a different mailbox on the same domain.")
            else:
                result.append("From and Reply-To list the same mailbox.")
        elif "From" in addresses and "Reply-To" not in headers:
            result.append("With no Reply-To header, replies normally go to the From address.")
        else:
            result.append("There is insufficient address information to compare the reply destination.")

        result.append(_describe_return_path(headers, addresses.get("From")))

    result.append(
        "Display names are sender-supplied. Pasted headers do not verify the sender, "
        "email authentication, or whether the message is safe."
    )
    return _stl008_sanitize_output("\n".join(result))


def main():
    print("Paste the message, then press Control+D on a blank line.", file=sys.stderr)
    message = sys.stdin.read(MAX_INPUT_CHARS + 1)
    if len(message) > MAX_INPUT_CHARS:
        print(OVERSIZED_INPUT, file=sys.stderr)
        return 2
    message = message.strip()
    if not _has_visible_content(message):
        print("No message entered.", file=sys.stderr)
        return 1
    checker = check_email_headers if "--email-headers" in sys.argv[1:] else check_message
    print(checker(message))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
