# Payment fixture schema validation

On November 28, 2026, the Trustspan fixture passed validation against both archived ISO 20022 message-schema editions. The files were downloaded from the [official ISO 20022 catalogue](https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive). The header schema came from the [Business Application Header V02 archive](https://www.iso20022.org/message-set/651/download). The payment schema came from the [pacs.008.001.08 XSD download](https://www.iso20022.org/message/14231/download).

| Input | SHA-256 |
|---|---|
| `fixtures/payment.xml` | `8d7e98d432e1ac5a4d97be99cf72dbce5e7b947f603d6161c0821f4456e904bb` |
| `head.001.001.02.xsd` | `730d4f342859b57be250b4215973adc36c7e60b0c48f171e1b4b5584dc355247` |
| `pacs.008.001.08.xsd` | `cf048155f70cacd03f1f1dfadf66cba8752be93c249c267351782fd6adb023f7` |

```sh
java java/SchemaCheck.java --pinned fixtures/payment.xml head.001.001.02.xsd pacs.008.001.08.xsd
```

The Java 21 checker verifies all three digests and validates the header and body individually from the verified bytes. Retain the JSON output with the source revision. Use the same local schema files to reproduce the report without network access. The report identifies the evidence as a fixture. The three-argument mode remains available to diagnose other schema inputs and reports their digests. Payment-rail usage rules and the lab wrapper have separate validation scopes. [Interop Lab profiles](profiles.md) · [Trust Observability priorities](must-have-features.md#competitive-baseline)
