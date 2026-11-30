---
title: App privacy policy
description: What the open-dmcn app for iPhone does with your data. It collects nothing, has no analytics, ads or tracking, and talks only to the mail server you sign in to.
---

# App privacy policy

This policy covers the open-dmcn app for iPhone, published by DMCN LLC. It took effect on
30 November 2026.

## The short version

The app collects nothing. It has no analytics, no ads and no tracking, and it sends nothing to
DMCN LLC. It talks only to the mail server you sign in to.

## What stays on your phone

- **Your keys.** They are kept in the iPhone's keychain, for this device only. They are not
  synced to iCloud, and a backup of the phone cannot put them onto a different device.
- **Your mail, once opened.** Mail is decrypted on the phone. The app keeps a search index and
  a few settings on the device.
- **Your block list.** The senders you block are remembered on the phone and are not sent to
  the server.
- **Face ID or Touch ID.** If you choose to unlock with it, the check is done by the iPhone.
  The app never sees your face or fingerprint data.

Removing an account from the app deletes that account's keys and search index from the phone.

## What goes to your mail server

The app connects to the server you typed in when you set it up, and to nothing else. That
server receives what a mail service needs to work:

- your address and your public keys;
- the mail you send and receive, encrypted so the server cannot read it;
- your folders, labels, contacts, drafts and settings, encrypted so the server cannot read them;
- a name for each of your devices, encrypted the same way;
- the ordinary details of any internet connection, such as your IP address and the time.

Whoever runs that server decides how long it keeps this and who can see it. That may be a
company, your employer, or you. Their privacy policy covers it, not this one. DMCN LLC has no
access to a server it does not run.

## Mail to and from ordinary email

When you write to an ordinary email address, or one writes to you, the message passes through
your server's bridge to the email system. From the bridge onward it works as email always has,
and the bridge and the other person's email provider can read the message.

## Pictures in mail

Pictures that are part of a message are shown. Pictures that a message tries to fetch from the
internet are blocked unless you turn them on in Settings. If you turn them on, the site that
holds a picture sees your IP address and learns that you opened the message.

## Links

A link you tap opens in your browser. From there, the site you visit and your browser's own
settings apply.

## What Apple may share with us

If you have agreed on your iPhone to share diagnostics with app developers, Apple sends us
crash reports and usage figures that do not identify you. This is Apple's feature and is
controlled in the iPhone's Settings, under Privacy & Security, Analytics & Improvements.

## Children

The app is not aimed at children, and we do not knowingly collect anything from anyone.

## Changes

If this policy changes, the new version will be posted on this page with a new date.

## Contact

Send questions about this policy to [privacy@dmcn.dev](mailto:privacy@dmcn.dev).

The app's source code is public, so every statement here can be checked:
[open-dmcn-apple on GitHub]({{repo}}-apple).
