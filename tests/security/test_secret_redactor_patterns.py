from core.secrets.store import SecretRedactor


def test_redacts_common_key_value_credentials():
    redactor = SecretRedactor()
    text = 'api_key="sk_live_example" password: hunter2 client-secret=abc123'
    result = redactor.redact_text(text)
    assert 'sk_live_example' not in result
    assert 'hunter2' not in result
    assert 'abc123' not in result
    assert result.count('[REDACTED]') == 3


def test_redacts_provider_tokens_and_jwt():
    redactor = SecretRedactor()
    provider_token = 'ghp_' + ('a' * 30)
    jwt = '.'.join(('a' * 20, 'b' * 20, 'c' * 20))
    result = redactor.redact_text(f'token={provider_token} session={jwt}')
    assert provider_token not in result
    assert jwt not in result
    assert result.count('[REDACTED]') >= 2


def test_redacts_pem_private_key_block():
    redactor = SecretRedactor()
    private_key = (
        '-----BEGIN PRIVATE KEY-----\n'
        'MIIEv-example-private-material\n'
        '-----END PRIVATE KEY-----'
    )
    result = redactor.redact_text(f'config:\n{private_key}\nend')
    assert 'MIIEv-example-private-material' not in result
    assert '[REDACTED PRIVATE KEY]' in result


def test_preserves_non_sensitive_diagnostic_text():
    redactor = SecretRedactor()
    text = 'task_id=123 status=failed host=example.test'
    assert redactor.redact_text(text) == text
