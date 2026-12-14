# PacketWise

Network troubleshooting and deployment tools for iPhone and iPad, built for field techs and site admins. Scans your Wi-Fi subnet and lists devices with IP, name and response time, plus a radial map view.

## Run
1. Open `PacketWise.xcodeproj` in Xcode 26 or later (iOS 26+).
2. Select the PacketWise target → Signing & Capabilities → choose the EpiGlyph LLC team. Bundle ID: `com.epiglyph.PacketWise`.
3. Run on your iPhone/iPad. Allow Local Network access when asked, then scan again.

## Notes
- iOS doesn't allow apps to read MAC addresses or the ARP table, so devices are found only by probing common TCP ports. Devices that ignore all of them won't appear.
- Only the Wi-Fi (en0) subnet is scanned; subnets larger than /22 are limited to your /24.

© 2026 EpiGlyph LLC
