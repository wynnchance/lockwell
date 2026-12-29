# Lockwell recovery drill

Do this with dummy accounts and dummy passwords only. Do not use real credentials until every step below succeeds on both a phone and a PC.

## Before you start

- Use two devices: one phone and one computer.
- Create a throwaway email address for the drill, for example `drill@example.com`.
- Choose a dummy master password you will not reuse, for example `Drill-Master-2026`.
- Keep a notes file for the recovery key, backup file, and any quarantine file the drill produces.

## 1. Install the app on both devices

1. Open Lockwell in the browser on the PC.
2. Install it as an app if the browser offers that.
3. Repeat on the phone.
4. Confirm both devices can open the same Lockwell address over HTTPS.

## 2. Create a dummy vault and add items

1. On the PC, create the dummy account.
2. Add at least three items:
   - a login with a username and password
   - a second login
   - a secure note
3. Confirm the header says the vault is encrypted locally and synced.
4. On the phone, sign in with the same dummy account.
5. Confirm the same three items appear.

## 3. Make a recovery kit and an encrypted backup

1. On the PC, open Settings.
2. Create a recovery kit. Save the downloaded kit file. The recovery key appears on screen once: print it or write it down, and keep it apart from the kit file.
3. Export an encrypted backup with the dummy master password. Save that file too.
4. Open the kit file in a text editor. Confirm it does not contain the dummy item passwords in readable text, and that it does not contain the recovery key.

## 4. Go offline and edit

1. On the phone, turn on airplane mode or otherwise disconnect.
2. Unlock the vault if it locked.
3. Change one password and add one new login.
4. Confirm the phone still shows the edits while offline.
5. Reconnect the phone and confirm the PC later receives those edits, or that Lockwell asks which copy to keep if both devices changed.

## 5. Recover with the kit

1. On a device that does not already have the vault unlocked, choose **Recover with a recovery kit**.
2. Enter the dummy email and the recovery key. Try it once with the kit file attached and once without it (online recovery).
3. Set a new dummy master password, for example `Drill-Master-Recovered-2026`.
4. Confirm the recovered vault contains the dummy items.
5. Sign in on the other device with the new dummy master password and confirm the same items appear.
6. The old dummy master password should no longer sign in.

## 6. Restore from the encrypted backup

1. Sign out, or use a fresh browser profile.
2. Choose **Restore an encrypted backup**.
3. Select the backup file and the master password that was used when the backup was exported.
4. Sign in and confirm the backup contents can be saved into the vault.
5. Confirm this restore works even if you temporarily disconnect from the network after the file is already on the device.

## 7. Test history and the recycle bin

1. Change a login password and confirm **Previous passwords** shows the old one.
2. Confirm the password-history note says each login keeps up to 20 previous passwords.
3. Delete an item and confirm it appears in the recycle bin.
4. Restore it and confirm it returns to the vault.
5. Open **Version history** and confirm the limit text says versions are kept for 30 days and that edits within 15 minutes are combined.
6. Restore an earlier version and confirm the vault changes, then restore forward again if needed.

## 8. Test two tabs and sign-out

1. On the PC, open Lockwell in two tabs and unlock both.
2. Add a different item in each tab.
3. Confirm both items remain. Neither tab should erase the other tab's newer edit.
4. Sign out in one tab while the other tab is idle.
5. Confirm the signed-out tab does not reopen the previous account by itself after a refresh.

## 9. After the drill

1. Delete the dummy account data from both devices with **Forget this device**, or leave the dummy account unused.
2. Destroy the dummy recovery kit, backup, and notes if you do not need them.
3. Only then create the real vault, make a fresh recovery kit, and store that kit offline.
