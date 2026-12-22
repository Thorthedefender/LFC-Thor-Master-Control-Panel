package lfc.owner.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.text.InputFilter;
import android.widget.EditText;
import android.widget.Toast;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import lfc.bench.BenchProfile;

/** Explicit file import plus independently supplied Pi fingerprint, never auto-connect. */
final class BenchProfilePicker {
    static final int REQUEST=4821;
    private BenchProfilePicker(){}
    static void open(Activity activity){
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.setType("*/*");
        activity.startActivityForResult(i,REQUEST);
    }
    private static byte[] read(Activity a,Uri uri)throws Exception{
        try(InputStream in=a.getContentResolver().openInputStream(uri);ByteArrayOutputStream out=new ByteArrayOutputStream()){
            if(in==null)throw new IllegalArgumentException("Profile unavailable");
            byte[] buffer=new byte[2048];int n;
            while((n=in.read(buffer))!=-1){if(out.size()+n>16384)throw new IllegalArgumentException("Profile too large");out.write(buffer,0,n);}
            return out.toByteArray();
        }
    }
    static void result(Activity a,Intent data,Runnable changed){
        if(data==null||data.getData()==null)return;
        try{
            final byte[] raw=read(a,data.getData());
            String preview=BenchProfile.previewFingerprint(raw);
            EditText fingerprint=new EditText(a);fingerprint.setHint("SHA-256 from Pi test console");
            fingerprint.setContentDescription("Independent Pi test certificate SHA-256");fingerprint.setSingleLine(true);
            fingerprint.setSaveEnabled(false);fingerprint.setFilters(new InputFilter[]{new InputFilter.LengthFilter(64)});
            new AlertDialog.Builder(a).setTitle("Verify owner-only private test bench")
                .setMessage("Imported certificate fingerprint (unverified):\n"+preview+"\n\nCompare this with the physical Pi console and independently enter its SHA-256. Never use a profile from an unknown source. Use only the separate owner test profile; no real credentials.")
                .setView(fingerprint).setNegativeButton("Cancel",null).setPositiveButton("Verify and use",new android.content.DialogInterface.OnClickListener(){public void onClick(android.content.DialogInterface dialog,int which){
                    try{RuntimeOwnerBench.select(raw,fingerprint.getText().toString().trim().toLowerCase(java.util.Locale.ROOT));changed.run();}
                    catch(Exception denied){Toast.makeText(a,"Profile denied, expired, wrong audience or fingerprint. Connection unchanged.",Toast.LENGTH_LONG).show();}
                }}).show();
        }catch(Exception denied){Toast.makeText(a,"Invalid or unreadable public test profile.",Toast.LENGTH_LONG).show();}
    }
}
