##### VM Config

1. Set the disk size to at least 80 GB
2. Set at least 2 GB (2048 MB) for basic tasks. If your host system has more memory, allocate 4 GB (4096 MB) for better performance.
3. Assign 2 processors and 2 cores per processor to improve the machine’s speed.

4. After the first login, update your system to ensure you have the latest software and security patches
```
sudo apt update && sudo apt upgrade -y
```
5. Installing VMware Tools - VMware Tools is software that makes your virtual machine work more smoothly. For example, it allows you to adjust the screen resolution, share files between your computer and the virtual machine, and improve overall performance. Without it, the virtual machine might feel slow or limited.
```
sudo apt install open-vm-tools-desktop -y
```
6. Add a shared folder to send files from vm to windows and vice versa
```
Go to VM Settings > Options > Shared Folders.
Select "Always enabled" and click the Add (+) button to add a new share.
```
On Your VM - Open Terminal and install/update open-vm-tools
```
sudo apt update && sudo apt install open-vm-tools open-vm-tools-desktop -y
```
After rebooting, your shared folder should appear in /mnt/hgfs/ (e.g., /mnt/hgfs/YourShareName).
If it's empty or missing, open a terminal and run:
```
sudo mkdir -p /mnt/hgfs
sudo nano /etc/fstab
```
Add this line at the end of the file, then save (Ctrl+O) and exit (Ctrl+X):
```
vmhgfs-fuse /mnt/hgfs fuse defaults,allow_other,nofail 0 0
```
Run sudo mount -a or sudo reboot to mount it. You should now see your shared folder in the file manager under /mnt/hgfs. 


7. Always keep a snapshot of proper setup