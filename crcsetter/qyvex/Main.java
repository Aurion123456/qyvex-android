package qyvex;

import java.io.File;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import bin.zip.ZipEntry;
import bin.zip.ZipFile;
import bin.zip.ZipOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

public class Main {
    static class ApkInfo {
        public long m_CRC;
        public String m_Name;
        
        public ApkInfo(long crc, String Name)
        {
            this.m_CRC = crc;
            this.m_Name = Name;
        }
    };
    
    public static List<ApkInfo> setOldApkInfo(String apkname)
    {
        List<ApkInfo> info_list = new ArrayList<ApkInfo>();
        
        try {
            ZipFile zipFile = new ZipFile(apkname);
            Enumeration entries = zipFile.getEntries();
            while (entries.hasMoreElements()) {
                ZipEntry zipEntry = (ZipEntry) entries.nextElement();
                
                ApkInfo info = new ApkInfo(zipEntry.getCrc(), zipEntry.getName());
                info_list.add(info);
            }
        } catch (Exception e) {
            System.out.println(e);
        }
        
        return info_list;
    }
    
    // im not used to java lol
    public static void main(String args[]){  
        if (args.length < 2)
        {
            throw new IllegalArgumentException("2 Arguments Required: NewApk OldApk");
        }
        
        String sNewApk = args[0];
        String sOldApk = args[1];
        
        // check for valid apk endings
        if (sNewApk.length() > 4 && sOldApk.length() > 4)
        {
            String sFirstExt = sNewApk.substring(sNewApk.length() - 4);
            String sSecondExt = sOldApk.substring(sOldApk.length() - 4);
            
            if (!sFirstExt.equals(".apk") || !sSecondExt.equals(".apk"))
            {
                throw new IllegalArgumentException("Expected an APK!");
            }
        }
        else
        {
            throw new IllegalArgumentException("Filenames have less than 4 characters! Not enough for Name and extension ( eg a.apk )!");
        }
        
        List<ApkInfo> info_list = setOldApkInfo(sOldApk);
        
        try {
            ZipFile zipFile = new ZipFile(sNewApk);
            
            FileOutputStream file = new FileOutputStream(sNewApk.replace(".apk", "CRCEdited.apk"));
            ZipOutputStream OStream = new ZipOutputStream(file);
            OStream.setLevel(1);
            
            Enumeration entries = zipFile.getEntries();
            while (entries.hasMoreElements())
            {
                ZipEntry zipEntry = (ZipEntry) entries.nextElement();
                String name = zipEntry.getName();
                System.out.println(name);
                for (int i = 0; i < info_list.size(); i++)
                {
                    if ( name.equals(info_list.get(i).m_Name) )
                    {
                        zipEntry.setCrc(info_list.get(i).m_CRC);
                    }
                }
                OStream.copyZipEntry(zipEntry, zipFile);
            }
            OStream.close();
        } catch (Exception e) {
            System.out.println(e);
        }
        
        System.out.println("Changed CRCs!");
    }
}