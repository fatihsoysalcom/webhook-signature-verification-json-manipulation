# Webhook Signature Verification JSON Manipulation

This example demonstrates how to verify webhook signatures, focusing on preventing JSON manipulation, especially in scenarios involving proxies. It shows how to generate a signature from a canonical JSON payload and then verify it against the raw received body, including a timestamp check to prevent replay attacks. The example illustrates successful verification, failed verification due to payload tampering, and failed verification due to an expired timestamp.

## Language

`python`

## How to Run

Save the code as `main.py`.
Run from your terminal: `python main.py`

## Original Article

This example accompanies the Turkish article: [Proxy Öncesi Webhook İmzalarını Doğrulama: JSON Manipülasyonuna Karşı Kalkanınız](https://fatihsoysal.com/blog/proxy-oncesi-webhook-imzalarini-dogrulama-json-manipulasyonuna-karsi-kalkaniniz/).

## License

MIT — see [LICENSE](LICENSE).
