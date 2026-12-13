Welcome to notseen, a zero-knowledge private encrypted notepad.

WHAT JUST HAPPENED
A new identity was created in THIS browser: a random 16-hex user id plus a random 256-bit master key. 
The key was generated here and is never sent to the server; it lives in this browser's localStorage.

HOW YOUR NOTES ARE STORED
- Every note  and its title  is encrypted in this browser with AES-256-GCM before upload. 
  The server only sees opaque ciphertext.
- Folders and their names are encrypted too. The server sees folder ids and sizes, never names.
- The file tree on the left is rebuilt from the server's file listing at any time,
-   the circular-arrow button rebuilds, even a lost display cache never loses notes.

MOVING TO ANOTHER COMPUTER

- [Export identity] lets you download a .npid file with your id & key, 
  encrypted under  a passphrase you choose (PBKDF2-SHA256, 250k iterations). 

- [Import identity] lets you import your npid identity on as other machines.
  to be able to access your notes anywhere.

- [Export notebook] lets you download a full backup of your identity, and 
   every note and folder, in one passphrase-encrypted file. 

- [Import notebook] lets you imort everything from another browser,
  restores your identity and your whole notebook.

- Warning: There is NO recovery anywhere. Lose a passphrase and its all gone. 
  Lose localStorage AND your exports and the notes are ciphertext forever. 
  The server cannot help you, that's the zero-knowledge trade-off.

A FEW WARNINGS
- Clearing this site's data deletes your key. Export first.
- Delete is delete: there is no trash. The server removes the file for good.
- While no administrator is registered, the offer to claim the role appears
  on the welcome screen. An admin can PURGE other users' files — never read
  them — and every purge is audit-logged server-side. A purge deletes your
  stored notes for good; the next time you open this app it notices, wipes
  the stale identity from this browser and starts you fresh.
