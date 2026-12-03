import { useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import type { Preview, FullBody } from '../lib/api/mailboxRest';
import type { ComposeReplyTo } from '../lib/compose';
import { useMessages } from '../lib/hooks/useMessages';
import { useFlags } from '../lib/hooks/useFlags';
import { useLabels, LABEL_COLORS } from '../lib/hooks/useLabels';
import type { LabelDef } from '../lib/api/labelStore';
import { useAuth } from '../lib/hooks/useAuth';
import { Button, IconButton, Input, Tag } from '../ds';
import { Icon } from './Icon';
import { ConfirmTrashButton } from './ConfirmTrashButton';
import { ColorSwatches } from './ColorSwatches';
import { lookupIdentity } from '../lib/api/client';
import { verifyBridgeAttestation, bridgeOriginalIndex, BridgeTrustTier, type BridgeAttestation } from '../lib/crypto/bridgeAttest';
import { verifyDeliveryReceipt, type DeliveryReceiptView } from '../lib/crypto/receiptAttest';
import { userAttachments } from '../lib/userAttachments';
import { useSearch } from '../lib/search/useSearchIndex';
import type { DecryptedAttachment } from '../lib/crypto/split';
import { HtmlMessageBody } from './HtmlMessageBody';
import { MessageChecks } from './MessageChecks';
import { sanitizeOutgoing } from '../lib/html/sanitize';
import { fromPlainText, escapeHtml } from '../lib/html/fromPlainText';
import { evaluateSenderTrust, type SenderTrust } from '../lib/crypto/senderTrust';
import { messageChecks } from '../lib/trust/checks';
import { loadKeyChange, type KeyChange } from '../lib/trust/lineage';
import { useContacts } from '../lib/hooks/useContacts';
import { useMailFilter } from '../lib/hooks/useMailFilter';
import { useSettings } from '../lib/hooks/useSettings';
import { blockKey, categorizeSender } from '../lib/trust/category';
import { contactFacts, directoryFacts } from '../lib/trust/pinnedKey';
import { senderLabel, sanitizeDisplayName } from '../lib/trust/displayName';
import { fromHex } from '../lib/crypto/keys';
import { formatBytes, formatDate, formatTime } from '../lib/format';

// GateReason names WHY the pending-queue gate is holding a body back. The four reasons are
// not interchangeable, and the difference decides what the reader can DO about it: an unknown
// sender is a question about a PERSON, which trusting settles for good; a legacy message the
// bridge could not authenticate is a doubt about THIS message that no decision about the
// address can ever settle, because the address is precisely the part anyone can forge. Saying
// "you don't know this sender yet" in that second case both misdescribes the problem and
// points at an action that will not lift the gate.
type GateReason = 'blocked' | 'unauthenticated' | 'impersonation' | 'unknown';

// gateCopy is the gate panel's wording for one reason, in both of its states: the message
// HIDDEN (nothing rendered, nothing fetched) and the message SHOWN AS PLAIN TEXT (escaped, so
// nothing in it can act on the reader). `who` is the sender as displayed, `first` how a sentence
// names them to the reader ("contact Ada another way"), `known` whether they are already on the
// owner's allowlist.
//
// WHY the gate closed is said once, in the checks strip above it (lib/trust/checks.ts) — a key
// that changed, checks that failed. The panel says what is being held back and what the reader can
// do about it, and does not restate the verdict in different words.
//
// What the gate actually withholds is the RENDERED message: HTML, remote images and attachment
// downloads, all of which hang off downloadsUnlocked and none of which `revealed` touches. It
// does not withhold the words, and deliberately so — "View as plain text" sits in this very
// panel, and the peek is safe precisely because escaped text cannot act on the reader. Say what
// is held back, and say that reading it costs nothing: a warning a reader can see is false teaches
// them to skip the next one.
//
// An unauthenticated message has no hidden state: it opens straight onto its plain text, because
// the doubt is about its links and formatting, not about whether to read it at all.
function gateCopy(
  reason: GateReason,
  who: string,
  first: string,
  { known, keyChanged, hasHtml, unconfirmed, unchecked, forged, disowned }: { known: boolean; keyChanged: boolean; hasHtml: boolean; unconfirmed: boolean; unchecked: boolean; forged: boolean; disowned: boolean },
): { hiddenTitle: string; hiddenDetail: string; plainTitle: string; plainDetail: string } {
  const links = 'Links show where they really go and cannot be clicked.';
  const checkFirst = `If you are not sure, contact ${first} another way, such as a phone call, before you trust ${keyChanged ? 'the new key' : 'them'}.`;
  switch (reason) {
    case 'blocked':
      return {
        hiddenTitle: 'You blocked this sender',
        hiddenDetail: `${who} is on your blocklist, so nothing in this message loads. You can still read it as plain text. Manage the list in Settings if the block was a mistake.`,
        plainTitle: 'Shown as plain text because you blocked this sender',
        plainDetail: links,
      };
    case 'unauthenticated': {
      // `unchecked` is mail whose checks could not be run at all, which is not the same as failing them.
      const title = unchecked
        ? 'Shown as plain text because this message could not be checked'
        : 'Shown as plain text because the checks failed';
      return {
        hiddenTitle: title,
        hiddenDetail: links,
        plainTitle: title,
        plainDetail: hasHtml ? `${links} The HTML version can hide where a link leads, so it stays off unless you choose it.` : links,
      };
    }
    case 'impersonation':
      // A key the directory does not list for this address. It names both things that look like
      // this, because the reader is the only one who can tell which it is, and there is nobody to
      // trust: trusting would pin the directory's key, not the one that signed this.
      if (forged) {
        const check = 'If you were expecting it, check with them by phone or text.';
        return {
          hiddenTitle: 'Message hidden until you decide',
          hiddenDetail: `This message says it is from ${who}, but it was not signed with the key on record for that address. It may be forged, or it may have been sent before they changed their key. Nothing in it loads while it is hidden. Reading the plain text is safe. ${check}`,
          plainTitle: 'Shown as plain text because it may be forged',
          plainDetail: `${links} Its formatting, images and attachments stay blocked unless you choose them. ${check}`,
        };
      }
      // The domain no longer stands behind the address. There is nobody to trust, so this does not
      // end on a decision that is not on offer.
      if (disowned) {
        const check = 'If you were expecting it, check with them by phone or text.';
        return {
          hiddenTitle: 'Message hidden until you decide',
          hiddenDetail: `The domain for ${who} no longer vouches for that address, so this message may not be from them. Nothing in it loads while it is hidden. Reading the plain text is safe. ${check}`,
          plainTitle: 'Shown as plain text because the sender is not vouched for',
          plainDetail: `${links} Its formatting, images and attachments stay blocked unless you choose them. ${check}`,
        };
      }
      return {
        hiddenTitle: 'Message hidden until you decide',
        hiddenDetail: `Nothing in this message loads while it is hidden. ${checkFirst}`,
        plainTitle: 'Shown as plain text until you decide',
        plainDetail: `${links} ${checkFirst}`,
      };
    case 'unknown':
      // `known` is not redundant here: a sender ON the allowlist still reaches this gate when the
      // verdict that would have admitted them could not be reached (an unreachable directory, an
      // unverifiable bridge classification). Telling that reader they "don't know this sender"
      // and pointing them at an allowlist they already added them to describes neither.
      return {
        hiddenTitle: 'Message hidden until you decide',
        hiddenDetail: unconfirmed
          ? `${who} is in your contacts, but this message could not be checked, so it may not be from them. Nothing in it loads while it is hidden. Reading the plain text is safe if that helps you decide.`
          : known
          ? `${who} is in your contacts, but this message does not match what you have on file. Nothing in it loads while it is hidden. Reading the plain text is safe if that helps you decide.`
          : `You don’t know this sender yet. Nothing in this message loads while it is hidden, so its formatting, images and attachments cannot reach you. Reading the plain text is safe if that helps you decide.`,
        plainTitle: 'Shown as plain text until you decide',
        plainDetail: `${links} Its formatting, images and attachments stay blocked until you trust ${first}.`,
      };
  }
}

// firstName is how a sentence addresses the sender: the first word of a name, or the whole
// address when there is no name to take one from.
function firstName(name: string, address: string): string {
  if (!name || name === address || name.includes('@')) return address;
  return name.split(/\s+/)[0] || address;
}

// initials for the sender's monogram: the first letters of a name's first two words, or the first
// two letters of an address (its separators and digits are noise: leo-5msr@… is "LE", not "L5").
function initials(name: string): string {
  const letters = (w: string) => Array.from(w).filter(c => /\p{L}/u.test(c));
  if (name.includes('@')) return (letters(name.split('@')[0]).slice(0, 2).join('') || '?').toUpperCase();
  const words = name.split(/\s+/).map(letters).filter(w => w.length > 0);
  const out = words.length > 1 ? words[0][0] + words[1][0] : (words[0] ?? ['?']).slice(0, 2).join('');
  return out.toUpperCase();
}


// The option that means "none of these — make one". A label id is 16 hex characters, so this
// cannot collide with one.
const NEW_OPTION = '__new__';


// How much of a bridged email's raw source "Show original" renders. The source can run to
// megabytes of base64 attachments; the headers people open it for are at the top, and the
// whole file is a download away.
const ORIGINAL_PREVIEW_BYTES = 256 * 1024;

// sanitizeFilename strips path separators, control chars, and leading dots before the
// name is used as a download target, so a hostile filename can't escape the download
// dir or masquerade (the browser's `download` attribute already forces save-to-disk).
function sanitizeFilename(name: string): string {
  const clean = (name || '')
    .replace(/[/\\]/g, '_')
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 200);
  return clean || 'attachment';
}

// downloadAttachment saves an attachment via a transient blob: URL. The blob is
// revoked on a delay so the (up to 25 MB) bytes aren't retained; nothing is opened
// inline, so a hostile content type can't execute in-page.
function downloadAttachment(a: DecryptedAttachment): void {
  const blob = new Blob([a.content as BufferSource], { type: a.contentType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = sanitizeFilename(a.filename);
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export interface MessageReaderProps {
  msg: Preview;
  sentView: boolean;
  onBack: () => void;
  onReply: (replyTo: ComposeReplyTo) => void;
  /** Tighter padding + smaller title on mobile. */
  mobile?: boolean;
  /** Overrides the mailbox body fetch — used for Sent messages, which read their
   *  self-sealed envelope from the personal store instead of the mailbox. Same
   *  FullBody shape, so the render path (body, attachments, HTML) is identical. */
  openFull?: (hash: string) => Promise<FullBody>;
  /** Deletes the message: to Deleted, or for good when it is already there. The list decides. */
  onDelete: () => Promise<void>;
  /** Set while the message waits in Deleted: when it goes for good, and how to take it back. */
  deleted?: { when: string; onRestore: () => void };
  /** Flag state + toggles (extrinsic metadata). onArchive omitted ⇒ archive hidden. */
  starred?: boolean;
  archived?: boolean;
  onToggleStar?: () => void;
  onArchive?: () => void;
}

/**
 * In-page email detail view. Renders in place of the message list (the design's
 * Reader pattern) rather than as a standalone route, so the inbox shell stays put.
 */
export function MessageReader({ msg, sentView, onBack, onReply, mobile = false, openFull, onDelete, deleted, starred, archived, onToggleStar, onArchive }: MessageReaderProps) {
  const { openMessageFull } = useMessages();
  const { labelsOf, folderOf, addLabel, removeLabel, setFolder } = useFlags();
  const { labels, folders, labelById, createLabel, createFolder } = useLabels();
  const { address } = useAuth();
  const { contactByAddress, nameFor, allowlist, pinKey, ready: contactsReady } = useContacts();
  const { filter: mailFilter, blockSender, ready: filterReady } = useMailFilter();
  const { settings } = useSettings();
  // Held in a ref: the body effect below must not re-fetch just because the index opened.
  const { noteBody } = useSearch();
  const noteBodyRef = useRef(noteBody);
  noteBodyRef.current = noteBody;

  // Extrinsic assignment for this message (labels are many; folder is single).
  const appliedLabelIds = labelsOf(msg.hash);
  const appliedLabels = appliedLabelIds.map(id => labelById(id)).filter((l): l is LabelDef => !!l);
  const availableLabels = labels.filter(l => !appliedLabelIds.includes(l.id));
  const currentFolder = folderOf(msg.hash);
  const currentFolderDef = currentFolder ? folders.find(f => f.id === currentFolder) : undefined;

  // Making a label or folder from here, on the message that prompted it. The rail lists them and
  // Settings names them; neither is any use mid-read, and leaving for Settings costs the place in
  // the mail. Creating and applying are ONE act — that is what the creators' returned id is for.
  const [creating, setCreating] = useState<'label' | 'folder' | null>(null);
  const [newName, setNewName] = useState('');
  const [newColor, setNewColor] = useState(LABEL_COLORS[0]);
  const [createBusy, setCreateBusy] = useState(false);
  const [createErr, setCreateErr] = useState('');

  const beginCreate = (kind: 'label' | 'folder') => {
    setCreating(kind); setNewName(''); setNewColor(LABEL_COLORS[0]); setCreateErr('');
  };
  const cancelCreate = () => { setCreating(null); setNewName(''); setCreateErr(''); };
  const confirmCreate = async () => {
    const n = newName.trim();
    if (!n || !creating) return;
    setCreateBusy(true); setCreateErr('');
    try {
      if (creating === 'label') await addLabel(msg.hash, await createLabel(n, newColor));
      else await setFolder(msg.hash, await createFolder(n));
      setCreating(null); setNewName('');
    } catch (e) {
      setCreateErr(e instanceof Error ? e.message : String(e));
    } finally {
      setCreateBusy(false);
    }
  };

  // A message I authored (my own address). True for Sent copies and for a message I
  // mailed to myself now shown as received — either way it's inherently trusted, so
  // the pending-sender gate and native-trust resolution below never apply to it.
  const sentByMe = address != null && msg.senderAddress.toLowerCase() === address.toLowerCase();
  const ownMessage = sentView || sentByMe;

  const [body, setBody] = useState<string | null>(null);
  const [bodyError, setBodyError] = useState<string | null>(null);
  const [attestation, setAttestation] = useState<BridgeAttestation | null>(null);
  // Delivery receipt: a bridge's signed confirmation that an outbound-to-legacy message we sent was
  // delivered (or failed). Verified server-side against the operator key, like a classification.
  const [receipt, setReceipt] = useState<DeliveryReceiptView | null>(null);
  // Whether the bridge attestation/receipt has settled (a verdict OR confirmed-none). The
  // sender_address of a bridged message is a legacy email, indistinguishable from a native one
  // until the classification verifies — so gate the trust UI on this to avoid flashing the wrong
  // verdict (or acting on the shared bridge key) before we know it's bridged.
  const [bridgeResolved, setBridgeResolved] = useState(false);
  // Native-sender trust (§14): anchors the signature-verified header key to the
  // directory + the owner's allowlist. Independent of the body fetch.
  const [nativeTrust, setNativeTrust] = useState<SenderTrust | null>(null);
  // What the directory can prove about a changed key: whether the key this reader pinned was
  // handed over in a signed rotation, or reported STOLEN by its owner. Loaded only when the
  // verdict is already key_changed, so an ordinary message costs nothing.
  const [keyChange, setKeyChange] = useState<KeyChange | null>(null);
  // Whether the directory verdict has SETTLED for this message. Distinct from
  // `nativeTrust !== null`, which can't tell "still resolving" from "resolved to nothing" —
  // and the gate must fail closed on the former. Reset per message by the msg.hash effect.
  const [nativeTrustReady, setNativeTrustReady] = useState(false);
  // Pending-queue gate: a non-allowlisted sender's body stays hidden until the owner
  // either trusts them or explicitly reveals it as plain text (§14.2, accept-once).
  const [revealed, setRevealed] = useState(false);
  // The owner's explicit decision about THIS message — the escape hatch for the gates that
  // trusting an address cannot lift. Bridged legacy mail whose SPF/DKIM/DMARC checks did not
  // pass is re-gated on every arrival by design (the address alone is spoofable, so an
  // allowlist entry can't stand in for the authentication that is missing); without a
  // per-message override there would be no way to ever read one. Deliberately scoped to the
  // open message: it unlocks exactly what trusting the sender unlocks (the HTML rendering,
  // attachment downloads) and asserts nothing about the next message claiming the same address.
  const [messageTrusted, setMessageTrusted] = useState(false);
  const [actioning, setActioning] = useState(false);
  // User-facing attachments (internal/protocol ones filtered out) + per-file download
  // acknowledgments. Downloads are gated on sender TRUST, NOT on `revealed`: the
  // plain-text peek is safe because text is escaped; a binary download is not.
  const [attachments, setAttachments] = useState<DecryptedAttachment[]>([]);
  const [ackedDownloads, setAckedDownloads] = useState<Set<number>>(new Set());
  // A bridged email's raw source as the bridge received it (headers and all), shown on
  // request as escaped text — the way to see who else it was addressed to, or why it was
  // classified as it was.
  const [original, setOriginal] = useState<DecryptedAttachment | null>(null);
  const [showOriginal, setShowOriginal] = useState(false);
  const originalText = useMemo(
    () => (original && showOriginal ? new TextDecoder().decode(original.content.subarray(0, ORIGINAL_PREVIEW_BYTES)) : ''),
    [original, showOriginal],
  );
  // The text/html rendering (when the message carries one). Rendered sanitized in a
  // sandboxed iframe — but ONLY for a trusted sender; a pending sender's plain-text
  // peek never renders HTML. `showHtml` toggles the HTML vs plain-text view.
  const [htmlBody, setHtmlBody] = useState<string | null>(null);
  const [showHtml, setShowHtml] = useState(true);
  // The "View HTML anyway" confirmation, open or not. Asked once more because what it renders is
  // exactly what the gate was holding back.
  const [confirmHtml, setConfirmHtml] = useState(false);
  // The attachment whose "Download anyway" is waiting on a confirmation.
  const [confirmDownload, setConfirmDownload] = useState<number | null>(null);

  const senderContact = contactByAddress(msg.senderAddress);
  // Content signature of the sender's allowlist entry — used as an effect dep so
  // trust re-evaluates only when the contact's provenance/pinned key actually
  // changes, not when a poll hands back a fresh (but equal) contacts array.
  const contactSig = senderContact
    ? [
        senderContact.provenance ?? '', senderContact.ed25519Pub ?? '', senderContact.x25519Pub ?? '',
        senderContact.adminKeyCustody ? '1' : '', senderContact.pinSeq ?? 0,
      ].join(':')
    : '';

  // buildReply assembles the payload the composer needs: recipients (Reply vs Reply All),
  // the Gmail-style quoted original, and the threading metadata (continue the thread +
  // reference this message). Everything it reads is already in scope here.
  const me = address?.toLowerCase();
  const notMe = (a: string) => a.toLowerCase() !== me;
  const dedupe = (arr: string[]): string[] => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const a of arr) { const k = a.toLowerCase(); if (a && !seen.has(k)) { seen.add(k); out.push(a); } }
    return out;
  };
  const buildReply = (all: boolean): ComposeReplyTo => {
    // Reply to the sender; on my OWN message, reply to the original recipients instead.
    const primary = sentByMe ? dedupe([...msg.to, ...msg.cc].filter(notMe)) : dedupe([msg.senderAddress].filter(notMe));
    const to = primary.length ? primary : [msg.senderAddress];
    // Reply All adds every other original recipient (To+Cc) as Cc, minus me and the To set.
    // msg.bcc is ignored — it's only present on my own Sent copy, never on received mail.
    const cc = all
      ? dedupe([...msg.to, ...msg.cc]).filter(notMe).filter(a => !to.some(t => t.toLowerCase() === a.toLowerCase()))
      : [];
    // Gmail-style quoted original, in both renderings — the composer picks the one that
    // matches its mode. Omitted until the body has loaded, so an early Reply just opens
    // with an empty body.
    const who = senderContact?.name ? `${senderContact.name} <${msg.senderAddress}>` : msg.senderAddress;
    const when = `${formatDate(msg.sentAt)} at ${formatTime(msg.sentAt)}`;
    // A record the domain disowns isn't attribution, so nothing is quoted under its address. Tested
    // here on the verdict itself: this runs before `disowned` below exists.
    const quotable = body != null && nativeTrust?.kind !== 'identity_unverifiable';
    const quote = quotable
      ? `On ${when}, ${who} wrote:\n` + body.split('\n').map(l => (l ? `> ${l}` : '>')).join('\n')
      : undefined;
    // The HTML quote re-emits the ORIGINAL sender's markup, so it goes back through the
    // outgoing allowlist first — we must never sign and send another party's unfiltered
    // HTML. Inline images are dropped: their cid: references point at the original
    // message's attachments, which this new message doesn't carry.
    let quoteHtml: string | undefined;
    if (quotable) {
      const inner = htmlBody ? sanitizeOutgoing(htmlBody).html.replace(/<img\b[^>]*>/gi, '') : fromPlainText(body);
      quoteHtml =
        `<div>On ${escapeHtml(when)}, ${escapeHtml(who)} wrote:</div>` +
        `<blockquote>${inner}</blockquote>`;
    }
    // Which of our addresses the reply goes out as is the composer's call (it knows the aliases);
    // hand it what the original was addressed to, or sent from when the original is ours.
    const sentTo = sentByMe ? [msg.senderAddress] : [...msg.to, ...msg.cc];
    return { to, cc, subject: msg.subject, quote, quoteHtml, replyToId: msg.messageId, threadId: msg.threadId, sentTo };
  };
  // Show Reply All only when it would add recipients beyond the plain reply (à la Gmail).
  const replyAll = buildReply(true);
  const showReplyAll = (replyAll.cc?.length ?? 0) > 0;

  // Fetch + verify the body on open (the inbox list only holds previews). Sent messages
  // use openFull to read their self-sealed envelope from the personal store; either way
  // it's the same FullBody. For bridged legacy mail, verify the bridge's signed
  // classification attestation client-side before trusting the tier it claims.
  useEffect(() => {
    let cancelled = false;
    setBody(null);
    setBodyError(null);
    setAttestation(null);
    setReceipt(null);
    setAttachments([]);
    setOriginal(null);
    setHtmlBody(null);
    setBridgeResolved(false);
    (openFull ?? openMessageFull)(msg.hash)
      .then(async full => {
        if (cancelled) return;
        noteBodyRef.current(msg.hash, full);
        setBody(full.bodyText);
        setHtmlBody(full.htmlBody ?? null);
        setAttachments(userAttachments(full.attachments));
        const originalAt = bridgeOriginalIndex(full.attachments);
        setOriginal(originalAt >= 0 ? full.attachments[originalAt] : null);
        const senderPub = msg.senderPublicKey ? fromHex(msg.senderPublicKey) : null;
        // Resolve both attestations before revealing the trust UI (each fails closed to null).
        const [a, r] = await Promise.all([
          verifyBridgeAttestation(full.attachments, senderPub).catch(() => null),
          verifyDeliveryReceipt(full.attachments, senderPub).catch(() => null),
        ]);
        if (cancelled) return;
        setAttestation(a);
        setReceipt(r);
        setBridgeResolved(true);
      })
      .catch(err => {
        if (cancelled) return;
        setBodyError(err instanceof Error ? err.message : 'Failed to load message body');
        setBridgeResolved(true); // body failed — unblock the UI so the error can render.
      });
    return () => { cancelled = true; };
  }, [msg.hash, msg.senderPublicKey, openMessageFull, openFull]);

  // Evaluate native-sender trust (skip your own Sent copies). The header key is
  // already signature-verified upstream; this anchors it to the directory + the
  // owner's allowlist. evaluateSenderTrust never throws. We do NOT blank the prior
  // verdict while re-resolving — keeping the last one visible avoids a badge flash on
  // a re-run; the msg.hash reset effect below clears it when a different message opens.
  useEffect(() => {
    // No native anchor is obtainable here (own mail, or no header key at all), so mark it
    // settled — otherwise the gate would fail closed forever on a message it can't anchor.
    if (ownMessage || !msg.senderPublicKey) { setNativeTrust(null); setNativeTrustReady(true); return; }
    let cancelled = false;
    evaluateSenderTrust(
      { senderAddress: msg.senderAddress, senderPublicKey: fromHex(msg.senderPublicKey), contact: senderContact },
      lookupIdentity,
    )
      .then(t => { if (!cancelled) setNativeTrust(t); })
      .catch(() => { if (!cancelled) setNativeTrust(null); })
      .finally(() => { if (!cancelled) setNativeTrustReady(true); });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- senderContact tracked via contactSig
  }, [msg.hash, msg.senderAddress, msg.senderPublicKey, ownMessage, contactSig]);

  // A verified bridge classification means the DMCN "sender" is a legacy email relayed by a
  // trusted bridge. Allowlist/block it by ADDRESS only — there is no directory key to pin, and the
  // shared bridge key (in sender_public_key) must never be pinned or blocked.
  const bridgedLegacy = attestation?.verified === true;

  // `attestation.verified` only proves the BRIDGE credential chains to an operator-trusted key —
  // it says NOTHING about whether the legacy sender passed SPF/DKIM/DMARC (that verdict is the
  // signed trust tier). Only a VerifiedLegacy tier is an actual anti-spoof proof: the bridge
  // rejects at SMTP solely on DMARC-fail-under-p=reject, so a spoof of a domain publishing no
  // SPF/DKIM arrives as UnverifiedLegacy and would otherwise sail through on the address alone.
  const bridgeAuthenticated = bridgedLegacy && attestation?.trustTier === BridgeTrustTier.VerifiedLegacy;
  // A bridge's record that could not be verified. Nothing stands behind the address it names, so
  // there is nobody to trust ("I trust the sender" looked that address up and found no identity),
  // but the message is still the owner's to read: its text straight away, its HTML if they ask.
  const bridgeUnverifiable = !!attestation && !bridgedLegacy;
  // The directory's active-distrust verdicts. evaluateSenderTrust already computes these; before
  // this they only drove the badge, so a message whose displayed sender the directory disowns
  // could still open if that address happened to sit in the address book.
  const nativeDanger = !bridgedLegacy && nativeTrust !== null
    && (nativeTrust.kind === 'key_mismatch' || nativeTrust.kind === 'key_changed' || nativeTrust.kind === 'identity_unverifiable');
  // The key matches, but the domain doesn't stand behind the address (revoked, or a chain that
  // failed to verify, which may pass again later). Its text can be read behind the gate, so a
  // person's past mail doesn't vanish on a DNS fault, but the address isn't presented as who it is
  // from: SPEC_CORE §3.
  const disowned = !bridgedLegacy && nativeTrust?.kind === 'identity_unverifiable';

  // Pending-queue category (§14.2). Your own Sent copies are never gated. Blocked/
  // pending senders' bodies stay behind the gate until trusted or revealed.
  //
  // A VERIFIED delivery receipt is the bridge's signed confirmation of your own outbound mail
  // (not an unknown sender) — bypass the pending gate. Only when verified: a spoofer can't forge
  // an operator-trusted bridge's receipt, so this can't be used to smuggle content past the gate.
  const trustBypass = ownMessage || receipt?.verified === true;
  const base: 'allowlisted' | 'pending' | 'blocked' = trustBypass
    ? 'allowlisted'
    : categorizeSender(msg.senderAddress, msg.senderPublicKey, senderContact, mailFilter);
  // A keyless (address-only) allowlist entry is a legacy sender: it has no pinned key because the
  // legacy sender has no DMCN keypair. The address alone is spoofable (any DMCN peer can put it in
  // a header), so it is NOT self-authenticating — the real anti-spoof proof is the bridge's signed
  // SPF/DKIM/DMARC classification. So honor a legacy allowlist entry ONLY for a bridge-AUTHENTICATED
  // message; a claimed-but-unauthenticated legacy address stays gated (possible spoof).
  //
  // A contact typed in by hand has no key and no provenance, and is held to the same rule whenever
  // nothing else vouches for the key: bridged mail, an unreachable directory, or an address with no
  // identity. Only the directory confirming the key that signed this lets it through.
  const keyVouched = nativeTrust !== null && nativeTrust.kind !== 'directory_missing';
  const senderIsLegacyContact = !!senderContact && !senderContact.ed25519Pub
    && (!!senderContact.provenance || bridgedLegacy || !keyVouched);

  // trustReady guards a cold load: don't gate (or show the body) until contacts + filter are
  // loaded, so we never flash the wrong state. A native sender the contact list would admit also
  // needs its directory anchor to have SETTLED — an address-book entry is not itself proof of
  // identity, so opening before the verdict lands would render content we might then retract.
  const needsNativeAnchor = !trustBypass && !bridgedLegacy && base === 'allowlisted';
  const trustReady = ownMessage
    || (contactsReady && filterReady && bridgeResolved && (!needsNativeAnchor || nativeTrustReady));

  let category: 'allowlisted' | 'pending' | 'blocked';
  if (trustBypass || base !== 'allowlisted') {
    category = base;
  } else if (senderIsLegacyContact && !bridgeAuthenticated) {
    category = 'pending'; // legacy address vouched for by nothing the bridge actually verified
  } else if (nativeDanger) {
    category = 'pending'; // the directory disowns the key that signed this header
  } else {
    category = base;
  }
  // The reason the gate will give, derived from the same facts that closed it.
  const gateReason: GateReason = category === 'blocked'
    ? 'blocked'
    : bridgedLegacy && !bridgeAuthenticated
      ? 'unauthenticated'
      : nativeDanger
        ? 'impersonation'
        : bridgeUnverifiable
          ? 'unauthenticated'
          : 'unknown';
  // A contact held at the gate because this message couldn't be checked. Trusting them again would
  // change nothing, since they are already a contact, so the choice is about this message alone.
  const unconfirmedContact = category === 'pending' && senderIsLegacyContact && gateReason === 'unknown';
  // A changed key on a native contact: the trust action re-pins rather than introduces, and the
  // panel says so ("Trust new key").
  const keyChanged = !bridgedLegacy && nativeTrust?.kind === 'key_changed';
  // Trusting is offered only where it can actually change the outcome. For a message whose checks
  // failed it cannot: the address is precisely the part anyone can forge, so an allowlist entry
  // cannot stand in for the authentication that is missing and the next message claiming it is
  // gated again. For a blocked sender the filter decides before the allowlist is ever consulted.
  // A button that silently does nothing is what made trusting feel broken on exactly the mail
  // that needs the decision.
  //
  // Nor can it where the key differs from the directory's: trusting pins the key the directory
  // lists, which is not the key that signed this, so the message stays exactly where it was.
  const forged = !bridgedLegacy && nativeTrust?.kind === 'key_mismatch';
  const trustActionable = gateReason !== 'blocked' && gateReason !== 'unauthenticated' && !disowned && !forged && !unconfirmedContact;
  // "View HTML anyway": the per-message override, scoped to the open message and expiring with
  // it. It grants exactly what trusting the sender would grant this message (its HTML, attachment
  // downloads) and asserts nothing about the next one; remote images stay off regardless (below).
  // Offered where the doubt is about THIS message's rendering — checks that failed, or a contact's
  // key that changed and is waiting on a decision — and only when there is HTML to show. Not for
  // 'blocked' (the owner's own standing decision, lifted by unblocking).
  //
  // A key the directory does not list (key_mismatch) and an address its domain disowns
  // (identity_unverifiable) get it too. The doubt there is the gravest there is, which is a reason
  // to say so in the confirmation, not to take the decision from the owner: a differing key is
  // also what mail sent before a key change looks like, and only the reader can tell which it is.
  const overrideActionable = !!htmlBody
    && (gateReason === 'unauthenticated' || gateReason === 'impersonation' || unconfirmedContact);
  const gated = trustReady && category !== 'allowlisted' && !messageTrusted;
  // A message whose checks failed opens straight onto its plain text: the doubt is about its links
  // and formatting, not about whether to read it. Every other gate starts hidden.
  const plainShown = gated && (revealed || gateReason === 'unauthenticated');
  // Attachment downloads unlock on sender TRUST (own message or allowlisted) or on the owner's
  // explicit decision about this message, plus the per-file "download anyway" acknowledgment.
  // Deliberately independent of `revealed`: the plain-text peek is safe because the text is
  // escaped and a binary download is not, so peeking is not a decision.
  const downloadsUnlocked = ownMessage || category === 'allowlisted' || messageTrusted;
  // HTML renders ONLY for a trusted sender (mirrors downloadsUnlocked) — a pending
  // sender's "View as plain text" peek shows escaped text, never rendered HTML.
  const htmlAllowed = !!htmlBody && downloadsUnlocked;
  // Remote images ride on htmlAllowed rather than on a gate of their own, so opting in can
  // only change WHAT a trusted sender's HTML may fetch — never WHICH senders get HTML. Off
  // by default; the reader turns it on in Settings → Privacy & security. The setting is about
  // TRUSTED senders, so "View HTML anyway" on a gated message never carries it: a remote image is
  // a read receipt, and the override is not a decision to send one.
  const remoteImagesAllowed = htmlAllowed && (ownMessage || category === 'allowlisted') && settings.remoteImagesForTrusted === true;
  // Inline images (disposition=inline) render inside the HTML body, so they're kept out
  // of the downloadable-attachment list.
  const downloadAttachments = attachments.filter(a => a.disposition !== 'inline');

  // Reset per-message UI (accept-once reveal + prior trust verdict) when the open
  // message changes, so nothing from the previous message lingers. The half-written label belongs
  // here for the same reason: this component is reused rather than remounted between messages
  // (InboxMain renders it without a key), so a create left open would follow the reader to the
  // next message and land on that one instead.
  useEffect(() => {
    setRevealed(false); setMessageTrusted(false); setNativeTrust(null); setNativeTrustReady(false);
    setAckedDownloads(new Set()); setShowHtml(true); setShowOriginal(false); setConfirmHtml(false); setConfirmDownload(null);
    setCreating(null); setNewName(''); setCreateErr('');
  }, [msg.hash]);

  // What the directory can prove about a key this reader had pinned and no longer matches. Asked
  // only once the verdict is already key_changed: the answer cannot unblock anything, so it is
  // worth a round trip exactly when there is something to explain.
  useEffect(() => {
    if (nativeTrust?.kind !== 'key_changed') { setKeyChange(null); return; }
    const pinned = contactFacts(senderContact)?.ed25519Pub;
    if (!pinned) return;
    let cancelled = false;
    void loadKeyChange(msg.senderAddress, pinned).then(c => { if (!cancelled) setKeyChange(c); });
    return () => { cancelled = true; };
  }, [nativeTrust?.kind, senderContact, msg.senderAddress]);

  // Lazy key-pin (§14.1.2): once a message from an unpinned CONTACT verifies with the header key
  // matching the directory key, record the keys so a later unsigned change is detectable. Runs at
  // most once per unpinned contact.
  //
  // Deliberately covers 'domain_verified' as well as 'allowlisted'. Pinning used to require the
  // contact to be allowlisted, which meant a contact added by hand on the Contacts page — no
  // provenance, no pinned key — never gained key-change protection no matter how much mail passed
  // between you. Both kinds already establish that header key == directory key, which is the only
  // precondition a pin needs; allowlisting is a statement about trusting the person, not about
  // whether the key we just saw is the one the directory served.
  useEffect(() => {
    const pinnable = nativeTrust?.kind === 'allowlisted' || nativeTrust?.kind === 'domain_verified';
    if (ownMessage || !pinnable || !senderContact || senderContact.ed25519Pub) return;
    let cancelled = false;
    lookupIdentity(msg.senderAddress)
      .then(dir => { if (!cancelled) return pinKey(msg.senderAddress, directoryFacts(dir)); })
      .catch(() => { /* best effort */ });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- senderContact tracked via contactSig
  }, [msg.senderAddress, ownMessage, nativeTrust?.kind, contactSig, pinKey]);

  // §14.2.1 per-message actions.
  const handleTrust = async () => {
    setActioning(true);
    try {
      if (bridgedLegacy) {
        // Legacy sender relayed by a trusted bridge: no DMCN directory entry / key to pin —
        // keyless allowlist by address (a user-discretion "I trust this email", not a key anchor).
        //
        // The name defaults to the one the message carried, because the owner clicked trust on a
        // screen showing that name AND the address together — so adopting it is what they meant.
        // From here it is an OWNER-given contact name like any other, which is why it is taken at
        // this deliberate moment and never silently.
        await allowlist({
          address: msg.senderAddress,
          name: senderContact?.name || sanitizeDisplayName(msg.senderDisplay) || msg.senderAddress,
          fingerprint: '',
          provenance: 'user_approved',
        });
        // The owner made this decision with this message's verdict in front of them, so it
        // opens THIS message — even though the allowlist entry alone will not open the next
        // one (unauthenticated legacy mail is re-gated every time, above). Without this the
        // click was a silent no-op on precisely the mail it was offered for: the contact was
        // written, the gate stayed shut, and nothing said why.
        setMessageTrusted(true);
      } else {
        const dir = await lookupIdentity(msg.senderAddress);
        await allowlist({
          address: msg.senderAddress,
          name: senderContact?.name || msg.senderAddress,
          fingerprint: dir.fingerprint,
          provenance: 'user_approved',
          // Pin the DIRECTORY facts: if the key disagrees with the header key
          // (impersonation), the sender stays pending rather than being trusted into the
          // inbox. Trusting is a deliberate decision, so this REPLACES any pin this
          // device holds and advances the repin sequence (useContacts.allowlist) — it is
          // the "re-verify after a rotation" path.
          ...directoryFacts(dir),
        });
      }
    } catch { /* leave pending; the badge already flags any problem */ }
    finally { setActioning(false); }
  };
  const handleBlock = async () => {
    setActioning(true);
    try {
      // The key is blocked only when the directory confirms it is the sender's own (blockKey):
      // bridged mail is signed by the shared bridge key, and key-blocking that would hide ALL
      // bridged mail. Bridged mail therefore blocks by address and is hidden locally.
      await blockSender(msg.senderAddress, bridgedLegacy ? undefined : blockKey(nativeTrust, msg.senderPublicKey));
      // Into Deleted, so a block made in haste can still be walked back with the message intact.
      // One already there stays there: deleting it for good is its own decision.
      if (!deleted) await onDelete();
    } catch { /* ignore; close regardless */ }
    onBack();
  };

  const handleDelete = async () => {
    try {
      await onDelete();
    } catch { /* ignore; close regardless */ }
    onBack();
  };

  // Full recipient audience from the signed header (fallback to the singular
  // recipientAddress for pre-feature messages). Bcc only appears on the sender's own
  // Sent copy — recipient copies never carry it.
  const toList = msg.to.length ? msg.to : msg.recipientAddress ? [msg.recipientAddress] : [];
  // Mail addressed to nobody but us: the "to me"/"to me at <alias>" line below already says so,
  // and says it better, so a "To <that same address>" row above it is the same fact twice. It
  // read worst on an alias, where the address is long and the repetition exact. Any other
  // audience (a second recipient, a Cc) keeps the row — then it is carrying real information.
  const soleRecipientIsMe = toList.length === 1 && (
    toList[0].toLowerCase() === me
    || (msg.deliveredTo != null && toList[0].toLowerCase() === msg.deliveredTo.toLowerCase())
  );
  const counterparty = sentView ? toList[0] ?? '' : msg.senderAddress;
  // The header labels people by the name the owner gave them in Contacts first, then by
  // the display name the message itself carried (legacy mail's From name), then by the
  // address. The address stays visible alongside either name, so the actual identity is
  // never hidden behind a nickname — or behind a name a sender chose for itself.
  const contactName = nameFor(counterparty);
  const label = senderLabel(counterparty, contactName, sentView || disowned ? '' : msg.senderDisplay);
  const counterpartyName = disowned ? 'Sender not vouched for' : label.primary;
  const counterpartyAddress = disowned ? '' : label.secondary;
  const namedCounterparty = counterpartyAddress !== '';
  // The checks strip (lib/trust/checks.ts), held back until every fact it describes has settled so
  // it resolves straight to the right verdict instead of flashing "unknown" — or a native verdict
  // on a legacy address — first. A bridged message or a receipt needs no directory answer.
  const checksReady = ownMessage
    || (contactsReady && filterReady && bridgeResolved && (!!attestation || !!receipt || nativeTrustReady));
  const checks = checksReady
    ? messageChecks({
        address: msg.senderAddress,
        name: label.primary,
        recipients: dedupe([...msg.to, ...msg.cc]).length,
        own: ownMessage,
        attestation,
        receipt,
        trust: nativeTrust,
        keyChange: keyChange ?? undefined,
      })
    : null;
  // The gate's copy, resolved once from the reason the gate closed for.
  const senderFirst = firstName(label.primary, counterparty);
  const gc = gateCopy(gateReason, counterparty, senderFirst, { known: !!senderContact, keyChanged, hasHtml: !!htmlBody, unconfirmed: unconfirmedContact, unchecked: bridgeUnverifiable, forged, disowned });
  const trustLabel = keyChanged ? 'Trust new key' : 'I trust the sender';
  const htmlWarning = gateReason === 'unauthenticated' && !bridgeUnverifiable
    ? 'HTML can hide where links really lead. This message failed its checks. Remote images stay off either way.'
    : unconfirmedContact || bridgeUnverifiable
      ? 'HTML can hide where links really lead. This message could not be checked. Remote images stay off either way.'
      : forged || disowned
        ? 'HTML can hide where links really lead, and this message may not be from who it says it is from. Remote images stay off either way.'
      : `HTML can hide where links really lead. ${senderFirst === counterparty ? 'The' : `${senderFirst}’s`} new key is still unconfirmed. Remote images stay off either way.`;
  // What "Download anyway" must put to the reader, and have confirmed, before it releases a file.
  // Null where the one press is the acknowledgement, as for a sender who is merely unknown: where
  // the doubt is about who sent it, one press is not a decision.
  const downloadWarning = forged || disowned
    ? 'This message may not be from who it says it is from, and a file from it can be unsafe to open.'
    : gateReason === 'unauthenticated'
      ? 'Nothing confirms who sent this message, and a file from it can be unsafe to open.'
      : null;
  // A reply goes to the address the message names. Where the key differs that is not who wrote
  // it, so the reply would reach someone who did not. A disowned address is still its writer's:
  // the key matches, and the reply goes back to them.
  const canReply = !forged;
  const showSource = !!attestation?.verified && !!original && (!gated || plainShown);

  // The gate panel's actions, shared by its hidden and plain-text states. Delete and Block sit
  // apart, at the far end, so the decision the panel is asking for is the first thing in it.
  const gateActions = (plain: boolean) => (
    <div style={{ position: 'relative', display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--space-2)', marginTop: 'var(--space-1)' }}>
      {trustActionable && (
        <Button leftIcon={<Icon name="check" size={16} strokeWidth={2.4} />} onClick={handleTrust} disabled={actioning}>{trustLabel}</Button>
      )}
      {!plain && (
        <Button variant="secondary" onClick={() => setRevealed(true)}>View as plain text</Button>
      )}
      {plain && overrideActionable && (
        <div style={{ position: 'relative' }}>
          <Button variant="secondary" aria-expanded={confirmHtml} aria-controls="reader-html-confirm" onClick={() => setConfirmHtml(o => !o)}>View HTML anyway</Button>
          {confirmHtml && !mobile && (
            <HtmlConfirm warning={htmlWarning} onCancel={() => setConfirmHtml(false)} onConfirm={() => { setConfirmHtml(false); setMessageTrusted(true); }} floating />
          )}
        </div>
      )}
      {/* On a phone the row wraps, so Delete and Block take a line of their own rather than
          whichever of them happens to fit beside the decision. */}
      <div style={mobile ? { flexBasis: '100%', height: 0 } : { flex: 1, minWidth: 'var(--space-4)' }} />
      {/* In Deleted the toolbar's delete is for good and asks twice; a second, unasking one here
          would be the easier of the two to hit. */}
      {!deleted && <Button variant="secondary" leftIcon={<Icon name="trash" size={16} />} onClick={handleDelete} disabled={actioning}>Delete</Button>}
      {gateReason !== 'blocked' && (
        <Button variant="secondary" leftIcon={<Icon name="alert-octagon" size={16} />} onClick={handleBlock} disabled={actioning} style={dangerOutline}>Block sender</Button>
      )}
    </div>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: 'var(--surface-page)' }}>
      {/* Reader toolbar: back on the left; organising, then the message actions, on the right. */}
      <div style={{ height: 52, flex: 'none', display: 'flex', alignItems: 'center', gap: 2, padding: mobile ? '0 var(--space-2)' : '0 var(--space-4) 0 var(--space-3)', background: 'var(--surface-card)', borderBottom: '1px solid var(--border-default)' }}>
        <Button variant="ghost" size="sm" aria-label="Back to inbox" leftIcon={<Icon name="chevron-left" size={16} />} onClick={onBack}>Back</Button>
        <div style={{ flex: 1 }} />
        {deleted ? (
          <>
            <Button variant="ghost" size="sm" leftIcon={<Icon name="undo" size={16} />} onClick={deleted.onRestore}>Restore</Button>
            <ConfirmTrashButton aria-label="Delete forever" title="Delete forever" onConfirm={() => { void handleDelete(); }} />
          </>
        ) : (<>
        {creating === null && (
          <>
            <PickerButton
              icon="tag"
              label="Add label"
              value=""
              onChange={id => {
                if (id === NEW_OPTION) beginCreate('label');
                else if (id) void addLabel(msg.hash, id);
              }}
            >
              <option value="">Add label</option>
              {availableLabels.map(l => <option key={l.id} value={l.id}>{l.name}</option>)}
              <option value={NEW_OPTION}>New label…</option>
            </PickerButton>
            <PickerButton
              icon="folder"
              label="Move to folder"
              value={currentFolder ?? ''}
              onChange={id => {
                if (id === NEW_OPTION) beginCreate('folder');
                else void setFolder(msg.hash, id || undefined);
              }}
            >
              <option value="">No folder</option>
              {folders.map(f => <option key={f.id} value={f.id}>{f.name}</option>)}
              <option value={NEW_OPTION}>New folder…</option>
            </PickerButton>
            <div aria-hidden="true" style={{ width: 1, height: 20, margin: '0 6px', background: 'var(--border-default)' }} />
          </>
        )}
        {onToggleStar && (
          <IconButton aria-label={starred ? 'Unstar' : 'Star'} title={starred ? 'Unstar' : 'Star'} onClick={onToggleStar}>
            <Icon name={starred ? 'star-fill' : 'star'} style={starred ? { color: 'var(--warning)' } : undefined} />
          </IconButton>
        )}
        {onArchive && (
          <IconButton aria-label={archived ? 'Unarchive' : 'Archive'} title={archived ? 'Unarchive' : 'Archive'} onClick={onArchive}><Icon name="archive" /></IconButton>
        )}
        <IconButton aria-label="Delete" title="Delete" onClick={handleDelete}><Icon name="trash" /></IconButton>
        </>)}
      </div>
      {deleted && (
        <div role="status" style={{
          flex: 'none', display: 'flex', alignItems: 'center', gap: 'var(--space-2)',
          padding: 'var(--space-2) var(--space-4)', background: 'var(--surface-sunken)',
          borderBottom: '1px solid var(--border-default)', fontSize: 'var(--text-sm)', color: 'var(--text-body)',
        }}>
          <Icon name="trash" size={15} style={{ color: 'var(--text-muted)', flex: 'none' }} />
          <span>This message is in Deleted and will be deleted for good {deleted.when}. Restore it to keep it.</span>
        </div>
      )}

      <div style={{ overflowY: 'auto', flex: 1, padding: mobile ? 'var(--space-4)' : 'var(--space-8) var(--space-8) var(--space-10)' }}>
        <div style={{ maxWidth: 760, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: mobile ? 'var(--space-5)' : 'var(--space-6)' }}>
          <h1 style={{ margin: 0, fontSize: mobile ? 'var(--text-xl)' : 'var(--text-2xl)', fontWeight: 650, lineHeight: 1.25, letterSpacing: 'var(--tracking-tight)', color: 'var(--text-strong)', overflowWrap: 'anywhere' }}>
            {msg.subject || '(no subject)'}
          </h1>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: mobile ? 'var(--space-3)' : 14 }}>
              <div aria-hidden="true" style={{
                width: mobile ? 36 : 44, height: mobile ? 36 : 44, flex: 'none', borderRadius: '50%',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                background: 'var(--brand-subtle)', color: 'var(--brand-text)', fontSize: mobile ? 'var(--text-sm)' : 'var(--text-base)', fontWeight: 650,
              }}>
                {initials(disowned ? '?' : counterpartyName)}
              </div>
              <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 3 }}>
                <div title={sentView ? toList.join(', ') : disowned ? counterpartyName : counterparty} style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-2)', minWidth: 0, overflow: 'hidden', whiteSpace: 'nowrap' }}>
                  {sentView ? (
                    <span style={{ fontSize: 'var(--text-base)', fontWeight: 650, color: 'var(--text-strong)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      To <span style={{ fontWeight: 400, color: 'var(--text-muted)' }}>{toList.map(nameFor).join(', ')}</span>
                    </span>
                  ) : (
                    <>
                      <span style={{ fontSize: 'var(--text-base)', fontWeight: 650, color: 'var(--text-strong)', overflow: 'hidden', textOverflow: 'ellipsis', flexShrink: 0, maxWidth: namedCounterparty ? '60%' : '100%' }}>{counterpartyName}</span>
                      {namedCounterparty && <span style={{ fontSize: 'var(--text-md)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis' }}>{counterpartyAddress}</span>}
                    </>
                  )}
                </div>
                {!sentView && toList.length > 0 && !soleRecipientIsMe && (
                  <div title={toList.join(', ')} style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    To {toList.map(nameFor).join(', ')}
                  </div>
                )}
                {msg.cc.length > 0 && (
                  <div title={msg.cc.join(', ')} style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    Cc {msg.cc.map(nameFor).join(', ')}
                  </div>
                )}
                {msg.bcc.length > 0 && (
                  <div title={msg.bcc.join(', ')} style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    Bcc {msg.bcc.map(nameFor).join(', ')}
                  </div>
                )}
                <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                  {sentByMe ? 'from me' : msg.deliveredTo ? `to me at ${msg.deliveredTo}` : 'to me'} &middot; {formatDate(msg.sentAt)} &middot; {formatTime(msg.sentAt)}
                </div>
              </div>
              {canReply && (
                <IconButton variant="outline" aria-label="Reply" title="Reply" onClick={() => onReply(buildReply(false))}><Icon name="reply" /></IconButton>
              )}
              {canReply && showReplyAll && (
                <IconButton variant="outline" aria-label="Reply all" title="Reply all" onClick={() => onReply(replyAll)}><Icon name="reply-all" /></IconButton>
              )}
            </div>

            {/* What this message is filed under, and the in-place create the toolbar's pickers open.
                The pickers live in the toolbar; a label or folder made here is applied to this
                message in the same act — that is what the creators' returned id is for. */}
            {(appliedLabels.length > 0 || currentFolderDef || creating !== null) && (
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--space-2)' }}>
                {currentFolderDef && (
                  <Tag onRemove={() => void setFolder(msg.hash, undefined)}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}><Icon name="folder" size={12} />{currentFolderDef.name}</span>
                  </Tag>
                )}
                {appliedLabels.map(l => (
                  <Tag key={l.id} color={l.color} onRemove={() => void removeLabel(msg.hash, l.id)}>{l.name}</Tag>
                ))}
                {creating !== null && (
                  <>
                    <Input
                      value={newName}
                      onChange={e => setNewName(e.target.value)}
                      placeholder={creating === 'label' ? 'New label name' : 'New folder name'}
                      aria-label={creating === 'label' ? 'New label name' : 'New folder name'}
                      autoFocus
                      onKeyDown={e => { if (e.key === 'Enter') void confirmCreate(); if (e.key === 'Escape') cancelCreate(); }}
                      style={{ width: 180 }}
                    />
                    {creating === 'label' && <ColorSwatches selected={newColor} onPick={setNewColor} />}
                    <IconButton size="sm" aria-label={creating === 'label' ? 'Create label' : 'Create folder'}
                      disabled={createBusy || !newName.trim()} onClick={() => void confirmCreate()}>
                      <Icon name="check" size={15} />
                    </IconButton>
                    <IconButton size="sm" aria-label="Cancel" disabled={createBusy} onClick={cancelCreate}>
                      <Icon name="x" size={15} />
                    </IconButton>
                  </>
                )}
              </div>
            )}
            {createErr && (
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--danger)' }}>{createErr}</div>
            )}

            <MessageChecks view={checks} />
          </div>

          {/* The body, in one of three states. Until trust data has settled, a neutral placeholder
              rather than a flash of the gate or of the body. Behind the gate (§14.2), either HIDDEN —
              nothing rendered or fetched — or SHOWN AS PLAIN TEXT, escaped, so nothing in it can act
              on the reader; the peek is a deliberate, small deviation from §14.2.1's strict hide.
              Otherwise the message itself: its HTML for a trusted sender, else its text. */}
          {!trustReady ? (
            <div style={{ minHeight: 80, color: 'var(--text-muted)', fontSize: 'var(--text-base)' }}>Loading…</div>
          ) : gated && !plainShown ? (
            <section aria-label={gc.hiddenTitle} style={{ display: 'flex', flexDirection: 'column', gap: 14, padding: mobile ? 'var(--space-4)' : 'var(--space-6)', border: '1px solid var(--border-default)', borderRadius: 'var(--radius-md)', background: 'var(--surface-card)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 'var(--text-lg)', fontWeight: 600, color: 'var(--text-strong)' }}>
                <Icon name={gateReason === 'blocked' ? 'shield-off' : 'eye-off'} size={18} style={{ flex: 'none' }} />
                {gc.hiddenTitle}
              </div>
              <div style={{ maxWidth: 620, color: 'var(--text-muted)', fontSize: 'var(--text-md)', lineHeight: 1.6 }}>{gc.hiddenDetail}</div>
              {gateActions(false)}
            </section>
          ) : gated ? (
            <section aria-label={gc.plainTitle} style={{ display: 'flex', flexDirection: 'column', border: '1px solid var(--border-default)', borderRadius: 'var(--radius-md)', background: 'var(--surface-card)' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14, padding: mobile ? 'var(--space-4)' : 'var(--space-6)', borderBottom: '1px solid var(--border-default)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 'var(--text-lg)', fontWeight: 600, color: 'var(--text-strong)' }}>
                  <Icon name="file" size={18} style={{ flex: 'none' }} />
                  {gc.plainTitle}
                </div>
                <div style={{ maxWidth: 620, color: 'var(--text-muted)', fontSize: 'var(--text-md)', lineHeight: 1.6 }}>{gc.plainDetail}</div>
                {gateActions(true)}
                {confirmHtml && mobile && (
                  <HtmlConfirm warning={htmlWarning} onCancel={() => setConfirmHtml(false)} onConfirm={() => { setConfirmHtml(false); setMessageTrusted(true); }} />
                )}
              </div>
              <div style={{ minHeight: 120, padding: mobile ? 'var(--space-4)' : '22px var(--space-6)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-md)', lineHeight: 1.7, color: 'var(--text-body)', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
                <BodyText body={body} bodyError={bodyError} hasHtml={!!htmlBody} />
              </div>
            </section>
          ) : htmlAllowed && showHtml ? (
            <HtmlMessageBody html={htmlBody as string} attachments={attachments} allowRemoteImages={remoteImagesAllowed} />
          ) : (
            <div style={{ fontSize: 'var(--text-base)', lineHeight: 'var(--leading-relaxed)', color: 'var(--text-body)', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', minHeight: 80 }}>
              <BodyText body={body} bodyError={bodyError} hasHtml={!!htmlBody} />
            </div>
          )}

          {/* Attachments (§ trust gate): metadata is always shown; the actual download
              is disabled for a not-yet-trusted sender until they're trusted or the file
              is individually acknowledged. Files never open inline — always save-to-disk. */}
          {downloadAttachments.length > 0 && (
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-2)', fontSize: 'var(--text-sm)', fontWeight: 600, color: 'var(--text-strong)' }}>
                <Icon name="paperclip" size={15} />
                {downloadAttachments.length} attachment{downloadAttachments.length > 1 ? 's' : ''}
              </div>
              {!downloadsUnlocked && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', marginBottom: 'var(--space-2)', padding: 'var(--space-2) var(--space-3)', background: 'var(--warning-subtle)', color: 'var(--text-body)', fontSize: 'var(--text-sm)', borderRadius: 'var(--radius-md)' }}>
                  <Icon name="alert-triangle" size={15} style={{ color: 'var(--warning)', flex: 'none' }} />
                  {/* Where there is nobody to trust, it does not point at a decision that is not on offer. */}
                  <span>{trustActionable
                    ? 'Downloads are locked because you haven’t trusted this sender. Files from unknown senders can be unsafe.'
                    : 'Downloads are locked because nothing confirms who sent this. Files from unknown senders can be unsafe.'}</span>
                </div>
              )}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                {downloadAttachments.map((a, i) => {
                  const enabled = downloadsUnlocked || ackedDownloads.has(i);
                  return (
                    <div key={i} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)', padding: 'var(--space-3)', border: '1px solid var(--border-default)', borderRadius: 'var(--radius-md)', background: 'var(--surface-card)' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
                        <Icon name="file" size={18} style={{ color: 'var(--text-muted)', flex: 'none' }} />
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-strong)', fontSize: 'var(--text-sm)' }}>{a.filename || 'attachment'}</div>
                          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>{formatBytes(a.content.length)}{a.contentType ? ` · ${a.contentType}` : ''}</div>
                        </div>
                        {enabled ? (
                          <Button size="sm" variant="secondary" leftIcon={<Icon name="download" size={14} />} onClick={() => downloadAttachment(a)}>Download</Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            aria-expanded={downloadWarning ? confirmDownload === i : undefined}
                            aria-controls={downloadWarning ? 'reader-download-confirm' : undefined}
                            onClick={() => (downloadWarning
                              ? setConfirmDownload(c => (c === i ? null : i))
                              : setAckedDownloads(s => new Set(s).add(i)))}
                          >Download anyway</Button>
                        )}
                      </div>
                      {!enabled && downloadWarning && confirmDownload === i && (
                        <HtmlConfirm
                          id="reader-download-confirm"
                          label="Confirm allowing the download"
                          warning={downloadWarning}
                          cancelLabel="No, keep it locked"
                          confirmLabel="Yes, allow the download"
                          onCancel={() => setConfirmDownload(null)}
                          onConfirm={() => { setConfirmDownload(null); setAckedDownloads(s => new Set(s).add(i)); }}
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--space-2)' }}>
            {canReply && (
              <Button variant="secondary" leftIcon={<Icon name="reply" size={16} />} onClick={() => onReply(buildReply(false))}>Reply</Button>
            )}
            {canReply && showReplyAll && (
              <Button variant="secondary" leftIcon={<Icon name="reply-all" size={16} />} onClick={() => onReply(replyAll)}>Reply all</Button>
            )}
            <div style={{ flex: 1 }} />
            {/* The raw source, for bridged mail. Offered wherever the body itself is readable: it is
                escaped text like the plain-text peek, so the gate's peek is enough. */}
            {showSource && (
              <Button variant="secondary" aria-expanded={showOriginal} onClick={() => setShowOriginal(v => !v)}>
                {showOriginal ? 'Hide source' : 'View source'}
              </Button>
            )}
            {htmlAllowed && !gated && (
              <Button variant="secondary" onClick={() => setShowHtml(v => !v)}>
                {showHtml ? 'View plain text' : 'View HTML'}
              </Button>
            )}
          </div>

          {/* Saving the source as a file follows the attachment lock, since a mail app opening the
              .eml renders its HTML. */}
          {showSource && showOriginal && original && (
            <div>
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--space-2)' }}>
                {original.content.length > ORIGINAL_PREVIEW_BYTES && (
                  <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                    Showing the first {formatBytes(ORIGINAL_PREVIEW_BYTES)} of {formatBytes(original.content.length)}.{downloadsUnlocked ? ' Download it to see the rest.' : ''}
                  </span>
                )}
                <div style={{ flex: 1 }} />
                {downloadsUnlocked && (
                  <Button size="sm" variant="secondary" leftIcon={<Icon name="download" size={14} />} onClick={() => downloadAttachment(original)}>Download source</Button>
                )}
              </div>
              <pre style={{ margin: 'var(--space-2) 0 0', maxHeight: 480, overflow: 'auto', padding: 'var(--space-3)', background: 'var(--surface-sunken)', color: 'var(--text-body)', fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)', lineHeight: 'var(--leading-relaxed)', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', borderRadius: 'var(--radius-md)' }}>
                {originalText}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// An outlined danger button: the destructive action in a row of ordinary ones, marked by its
// colour rather than filled, so it does not outweigh the decision the row is asking for.
const dangerOutline: CSSProperties = {
  color: 'var(--danger)',
  borderColor: 'color-mix(in srgb, var(--danger) 45%, var(--surface-card))',
};

// BodyText is the message's words, with the two outcomes that are not words said as such: still
// loading, and a text rendering that is empty. An empty text rendering is a real outcome, not a
// failure — an image-only campaign mail renders down to no text at all — but an empty panel reads
// as one. Say which it is, and say it especially behind the gate, where the reader's next move is
// a decision about HTML they have not been shown.
function BodyText({ body, bodyError, hasHtml }: { body: string | null; bodyError: string | null; hasHtml: boolean }) {
  if (bodyError) {
    return (
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--space-2)', padding: 'var(--space-3)', background: 'var(--danger-subtle)', color: 'var(--danger)', fontFamily: 'var(--font-sans)', fontSize: 'var(--text-sm)', borderRadius: 'var(--radius-md)' }}>
        <Icon name="alert-triangle" size={16} style={{ marginTop: 1 }} />
        <span>Failed to load body: {bodyError}</span>
      </div>
    );
  }
  if (body === null) return <span style={{ color: 'var(--text-muted)' }}>Loading…</span>;
  if (body.trim() === '') {
    return (
      <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-sans)' }}>
        {hasHtml
          ? 'This message has no text version. Everything it says is in its HTML rendering.'
          : 'This message has no text content.'}
      </span>
    );
  }
  return <>{body}</>;
}

// PickerButton is a toolbar icon that opens a native picker. The select is real and covers the
// icon, invisible: the platform's own list, keyboard and screen-reader behaviour (and a phone's
// wheel picker) come with it, and nothing has to be rebuilt to look like a menu.
function PickerButton({ icon, label, value, onChange, children }: {
  icon: 'tag' | 'folder';
  label: string;
  value: string;
  onChange: (value: string) => void;
  children: ReactNode;
}) {
  const [focused, setFocused] = useState(false);
  return (
    <span title={label} style={{
      position: 'relative', width: 36, height: 36, flex: 'none', display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
      borderRadius: 'var(--radius-sm)', color: 'var(--text-body)', boxShadow: focused ? 'var(--focus-ring)' : undefined,
    }}>
      <Icon name={icon} size={18} />
      <select
        aria-label={label}
        value={value}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onChange={e => {
          const v = e.target.value;
          // The label picker always rests on its prompt; the folder picker on the current folder,
          // except when "New folder…" hands over to the create row.
          e.currentTarget.value = value;
          onChange(v);
        }}
        style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', opacity: 0, cursor: 'pointer', font: 'inherit', border: 0 }}
      >
        {children}
      </select>
    </span>
  );
}

// HtmlConfirm asks once more before a gated message's HTML is rendered. Floating under its button
// on a desktop, with the arrow pointing back at it; in the flow on a phone, where a box anchored to
// a button part-way along a wrapped row would run off the screen.
function HtmlConfirm({
  warning, onCancel, onConfirm, floating = false,
  id = 'reader-html-confirm', label = 'Confirm showing HTML',
  cancelLabel = 'No, stay with text only', confirmLabel = 'Yes, show HTML',
}: {
  warning: string;
  onCancel: () => void;
  onConfirm: () => void;
  floating?: boolean;
  // The same box asks before a file is released from a message that may be forged.
  id?: string;
  label?: string;
  cancelLabel?: string;
  confirmLabel?: string;
}) {
  const boxRef = useRef<HTMLDivElement>(null);
  // Escape, or a press anywhere outside the box and its button, closes it.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onCancel(); };
    const onDown = (e: PointerEvent) => {
      const t = e.target as Element | null;
      if (boxRef.current?.contains(t) || t?.closest?.(`[aria-controls="${id}"]`)) return;
      onCancel();
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('pointerdown', onDown);
    return () => { document.removeEventListener('keydown', onKey); document.removeEventListener('pointerdown', onDown); };
  }, [onCancel, id]);
  const border = 'color-mix(in srgb, var(--danger) 45%, var(--surface-card))';
  return (
    <div
      ref={boxRef}
      id={id}
      role="dialog"
      aria-label={label}
      style={{
        ...(floating ? { position: 'absolute', top: 'calc(100% + 12px)', left: 0, zIndex: 20, width: 360 } : {}),
        boxSizing: 'border-box', display: 'flex', flexDirection: 'column', gap: 12, padding: '14px 16px',
        border: `1px solid ${border}`, borderRadius: 8, background: 'var(--danger-subtle)', boxShadow: floating ? 'var(--shadow-md)' : undefined,
        color: 'var(--text-body)', fontSize: 'var(--text-sm)', lineHeight: 1.5,
      }}
    >
      {floating && (
        <div aria-hidden="true" style={{ position: 'absolute', top: -7, left: 28, width: 12, height: 12, background: 'var(--danger-subtle)', borderTop: `1px solid ${border}`, borderLeft: `1px solid ${border}`, transform: 'rotate(45deg)' }} />
      )}
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
        <Icon name="alert-triangle" size={16} style={{ color: 'var(--danger)', marginTop: 2 }} />
        <span>{warning}</span>
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: 8 }}>
        <Button size="sm" variant="secondary" autoFocus onClick={onCancel}>{cancelLabel}</Button>
        <Button size="sm" variant="secondary" onClick={onConfirm} style={{ ...dangerOutline, borderColor: 'var(--danger)', fontWeight: 600 }}>{confirmLabel}</Button>
      </div>
    </div>
  );
}
