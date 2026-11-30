---
title: The iPhone app
description: open-dmcn for iPhone is a mail app for servers that speak the DMCN Protocol. What it does, what you need to use it, where to report a problem, and where its source lives.
---

# The iPhone app

open-dmcn for iPhone is a mail app for servers that speak the DMCN Protocol. Your keys stay on
the phone, mail is decrypted there, and the app shows you which senders have been checked.

It is in testing and is not on the App Store yet. This page will link to it when it is.

<figure class="app-shots">
  <img src="/static/img/app/inbox.webp" width="402" height="874" alt="The inbox, with sample mail. Each row shows whether its sender was verified, is unverified, or may be forged.">
  <img src="/static/img/app/message.webp" width="402" height="874" alt="An open message from a trusted contact, with check marks for sender, domain, origin and encryption.">
  <img src="/static/img/app/menu.webp" width="402" height="874" alt="The menu: compose, the mail folders, the person's own folders and labels, contacts and settings.">
  <img src="/static/img/app/privacy.webp" width="402" height="874" alt="The privacy and security settings: the key's fingerprint, an encrypted backup, locking, and remote images.">
</figure>

## What it does

- Reads, writes, searches and files mail, with folders, labels, contacts and drafts.
- Marks each message with what was checked: who sent it, which domain vouches for them, and
  whether it came in from ordinary email.
- Holds back mail whose sender does not match the address it claims.
- Blocks pictures a message tries to fetch from the internet, unless you turn them on for
  senders you trust.
- Lists the devices on your account, and lets you approve a new one or remove one.
- Unlocks with Face ID, a passcode or a passphrase.

## What you need

- An iPhone with iOS 17 or later.
- A mailbox on a server that speaks the protocol. [Try it](/quickstart) shows how to run one.
- Your keys. Export an encrypted backup from the server's web mail, then import it in the app.

With no mailbox, you can still look around. On the first screen, choose **Explore with sample
mail**. It opens a made-up mailbox that is kept in memory and talks to no server.

## Help and problems

- Found a bug, or something that reads wrong? [Open an issue]({{repo}}-apple/issues).
- Have a question or an idea? [Start a discussion]({{repo}}-apple/discussions).

Please leave keys, backup files and the contents of your mail out of a report. Both places
are public.

## Source and privacy

The app is open source under Apache-2.0: [open-dmcn-apple]({{repo}}-apple). It collects nothing.
The [privacy policy](/app/privacy) says what stays on the phone and what goes to your server.
