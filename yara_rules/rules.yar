rule suspicious_password_phish
{
    meta:
        description = "Detects password phishing phrases in email text"
        severity = "medium"
    strings:
        $password_keyword = /password/i
        $verify_password = /verify\s*(your\s*)?password/i
        $reset_password = /reset\s*(your\s*)?password/i
    condition:
        any of them
}

rule suspicious_account_verification
{
    meta:
        description = "Detects account verification or login request phishing content"
        severity = "high"
    strings:
        $account_lock = /account\s*(has\s*)?(been\s*)?locked/i
        $verify_now = /verify\s*(your\s*)?(account|identity|details)/i
        $login_request = /(login|sign[- ]?in)\s*(to|into)?\s*(your\s*)?account/i
        $urgent_action = /(click\s*here|verify\s*now|update\s*now|confirm\s*now)/i
    condition:
        2 of them
}

rule suspicious_invoice_payment
{
    meta:
        description = "Detects invoice/payment scam phrases"
        severity = "medium"
    strings:
        $invoice = /invoice/i
        $overdue = /overdue/i
        $payment_due = /payment\s*(is\s*)?due/i
        $bill = /billing\s*(info|statement)/i
    condition:
        any of them
}

rule suspicious_phishing_url
{
    meta:
        description = "Detects suspicious phishing URLs in email text"
        severity = "high"
    strings:
        $suspicious_url = /https?:\/\/[^\s]*(verify|secure|account|login|reset|update|invoice|payment|bank)[^\s]*/i
    condition:
        $suspicious_url
}