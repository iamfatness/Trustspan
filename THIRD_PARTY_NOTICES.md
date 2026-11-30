# Trustspan third-party notices

This inventory describes dependencies referenced by the Trustspan source and tools used to generate the preview. Third-party components retain their respective licenses. Retain the exact notices and license texts supplied by each upstream package whenever its code, binaries, or font files are included in a distribution.

| Component | Use | Upstream license |
| --- | --- | --- |
| saxes 6.0.0 | XML parser installed by npm | [ISC at v6.0.0](https://github.com/lddubeau/saxes/blob/v6.0.0/LICENSE) |
| xmlchars 2.2.0 | Transitive XML dependency installed by npm | [MIT terms at v2.2.0](https://github.com/lddubeau/xmlchars/blob/v2.2.0/LICENSE) |
| AWS SDK for JavaScript v3 KMS and Route 53 clients and credential providers 3.1181.0 | AWS KMS lifecycle, Route 53 DNS operations, and short-lived role credentials | [Apache-2.0](https://github.com/aws/aws-sdk-js-v3/blob/main/LICENSE) |
| Bouncy Castle Java 1.87 | Maven resolves the Java interoperability libraries and transitives | [Bouncy Castle MIT-style license at the 1.87 tag](https://github.com/bcgit/bc-java/blob/r1rv87/LICENSE.html) |
| Motion 12.23.24 | The site loads an optional animation module from a CDN | [MIT at v12.23.24](https://github.com/motiondivision/motion/blob/v12.23.24/LICENSE.md) |
| DM Sans and Space Grotesk | The site requests fonts from Google Fonts | [DM Sans SIL OFL 1.1](https://github.com/google/fonts/blob/main/ofl/dmsans/OFL.txt) and [Space Grotesk SIL OFL 1.1](https://github.com/google/fonts/blob/main/ofl/spacegrotesk/OFL.txt) |
| FFmpeg and DejaVu Sans | The CI job uses these tools to render the preview movie and PNG | [FFmpeg licensing](https://ffmpeg.org/legal.html) and [DejaVu Fonts license](https://dejavu-fonts.github.io/License.html) |

The verified preview packaging script includes the reference policy, reports, summaries, evidence archive, demo, screenshot, and checksums. Node modules, Java libraries, encoder binaries, and font files are resolved or used by the build and are outside that attachment list. Review exact dependency versions and license files for any later container, package, offline installer, or bundled site release.
