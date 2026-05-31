
### ADB

### File Structure
```
# File Structure when Unzipped 

1. assets 
2. com                  
3. lib
4. META-INF
5. res
6. AndroindManifest.xml
7. classes.dex
8. resources.arsc
```
```
# File Structure when Decompiled using APKtool

1. assets                       (Same as in unzipping)
2. lib                          (Same as in unzipping)
3. original                     (This contains META-INF and the original AndroidManifest.xml)
4. res                          (Same as unzipping, but it incldues a directory named values whic contains the 
                                decompiled version of  resources.arsc gets)
5. unknown                      (this contains the com directory)
6. smali                        (This will contain the Java source code in smali format ie single class files)
7. AndroidManifest.xml          (this is the readable version in xml format, we can update this as rebuild the app using aoktool)
```
**Assets**

- This will contain normal stuff like images, video, audio etc
- This can also contains addiional file like certificate for certificate pinning process

**com**

- This is not much interesting for pentest

**lib**

- This is important,  as it contains (.so) shared object files, these are c/c++ compiled files. In android in addition to Java devloper are also allowed to use c/c++. Also its worth checking these files as c/c++ is hard to reverse engineer and developer may hide interesing information in it.

- In android java files are compiled as (.dex)

**META-INF**

- This is regarding signing process, every android app needs to be signed, meta-inf contains some certificates and 

**res**

The resource directory, this is similar to assets, it will contains images, videos and other assets

**classes.dex**

This is important one, it contains the Java Source Code, the java source code is cimpiled in dalvik(.dex) format

(.dex) Dalvik Executable: Normally Java is compiled into bytecode (.class) which is fine for a PC/Laptop architecture, but since this requires too much of resources to execute and its not possible to do so on android as it would heat up.

So for android the Java is compiled into Dalvik (.dex) format, this reqires less resources and works fine with ARM architecture of Android

(.odex) Optimised Dalvik executable

We can use `ghex` and `dexdump` to view the dex file

**resources.arsc**

this is not so interesting , it has information on some strings

