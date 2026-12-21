## Harmony (working title)

### Motivation

Discord is a popular piece of software for keeping in touch with friends and various communities, but like many other companies and pieces of software it is pulled in several directions and ultimately degrades itself in order to carve out more profit. As a VC backed piece of software, this trajectory is in some ways inevitable. However, much of its design does still work well, and despite its shortcomings it still offers a useful foundation to start designing something new. There have been several projects which have started from this same place but none of them match all of my specific goals, after having reviewed them. Such goals and (in my view) improvements over discord include:

- Fully open source server and client code (apache or gpl licensed, compared to discord closed source)
- Fully free to use and self-host (discord has paid options and lots of in-app advertising)
- Fast and efficient (discord is an electron app, although they have been working more recently on a rust rewrite)
- High-quality voice/video streaming (discord aggressively limits bitrates even for paid users)

Projects which come close to this but don't achieve it include https://github.com/ancsemi/Haven (although it's a good reference for some functionality) and https://griasdi.github.io/ (closed source, targets a few things that here are non-goals)

### High-level design and features

- Primarily rust
- Cross-platform, supporting windows/linux/macos and web
- Potentially non-web platforms can use https://github.com/tauri-apps/tauri

- Devices and Users
  - Each user identity is tied to a single server
  - Each device generates a keypair which is used for signing and auth, including authorizing other devices to access the same users (eg desktop and phone logging in and seeing the same user)
  - Each device can be associated with at most one user per server, but can be used across many different servers
  - A slug for the root device public key for a given user is effectively public, and can be used to tie identity across servers, so that it is possible to detect impersonation

- Application
  - Built around an arbitrary and configurable setup of individual channels
  - Text channels
    - supports custom emojis, images, gifs, embedded video
  - Voice channels
    - focus on high-quality audio
    - primarily p2p for low latency, but optionally we can fallback to bridging via the server for lower bandwidth use
    - local noise suppression
      - ideally modular for easy experimentation between different models (https://github.com/rikorose/deepfilternet seems good)
  - webcam video/screen sharing
    - focus on high-bitrate video with options to balance latency and quality as needed
  - File sharing
  - DMs are separate from channels but still are local to the server

- Administration
  - Users are grouped into roles with a default baseline role
  - Certain actions are gated by role server-wide
    - Ability to send DMs to users within the server
    - Creating/invalidating invites
    - Uploading and max filesize for files/media
    - Creating/modifying/removing channels
    - Kicking/banning/muting users
    - Modifying role permissions
  - Other actions are gated by role per channel
    - Visibility of channel
    - Sending and reading messages in text channels
    - Joining and speaking in voice channels
  - Server host gets dedicated admin page and sets an admin password during setup
    - Admin page is local/private network only and bound to a different port from the main application
    - From here, admin can be given to a particular account based on their root device id
  - Admin user can access settings either through this private page or the main app once their device has been authorized as the server admin
  - Admin has access to additional server-level settings such as
    - Newly joined users joining a waiting room and not getting server access until direct per-user approval
    - Potentially changing the root device expected for a given user to a different previously used device as a vector for account recovery

### Device signing scheme

As briefly mentioned above, user identity is tied to device identity, and devices can sign for one another to chain them and allow multiple devices to authenticate as a given user. There is no central server which authenticates user logins and no way to recover an account from a password if all devices are lost. The first device used to join a server is considered the "root" device for that server, and so connecting from other devices requires that device to be paired to the original device. For example, if we have device A, device B, user U1 and server S1, we might see the flow:

- A connects to S1, registers a new user U1
  - S1 tracks for U1 that the expected device is A's public key, or a hash derived from it
- B connects to S1, no existing user
- B scans a qr / copies a code from A or vice versa to pair the two devices
  - A now carries a signed pairing from B and vice versa
- B reconnects to S1, advertises its own key and the signed pairing from A
  - S1 recognizes A's signature and allows B to connect as U1
  - S1 associates B with U1, but keeps A as the "root" device

If we extend this to a second server S2 and a second user U2:

- B connects to S2 and registers a new user U2
  - S2 associates U2 with B as the root device
- A connects to S2 and connects as U2
  - A already carries B's signed pairing, which S2 recognizes
  - S2 associates A with U2 but keeps B as the "root" device

Then as a consideration, if B is lost or taken over, A can un-pair from B and then when next connected to S1 and S2, each server will see the explicit un-pair entry in the pairing list and disassociate the two devices by tracking their own explicit unpair. For S1, A can still connect as U1 but now cannot connect as U2, as B was still the root device. A few possible mechanisms to resolve this:

- Allow for "root" device migration while the user still has control over both devices. For example, during pairing, one devices can be used as a the dedicated root and in addition to tracking a pairing message on the chain, a root transfer message is also added so that servers tracking B automatically switch to A the next time that either device connects (since both devices carry the signed message). In the above scenario, it's easier to lose a phone than an entire PC, so making the PC the "root" device for both users in some way is safer. This could also be used when intentionally transferring off of a device which is planned to be wiped/thrown out/sold/whatever.
- Allow for server admins to manually change what device is the root device for a given user (picking from a list of prior devices). This is maybe the sketchiest option to me, but also relatively easy assuming there's out-of-band communication that can happen.
- Allow for per-user recovery code generation to associate a user with a new device. Probably the safest, simplest option, although it requires a the user to track this file somehow and is its own vector for takeover.

This all is assuming the user chooses to unpair the device - an old phone sitting in a drawer doesn't technically need to be unpaired or migrated off of, even if it might be desirable in some cases.

### TODO

- Specific data model
