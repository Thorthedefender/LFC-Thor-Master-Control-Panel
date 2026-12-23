package lfc.owner.android;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.text.InputFilter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;

/** Local test setup: public key record for Thor, then one approved public profile. */
final class BoundOwnerSetup {
    private BoundOwnerSetup(){}
    static void enrollment(Activity activity){
        EditText peer=new EditText(activity);peer.setSingleLine();peer.setHint("This device's local ULA IPv6 (fd…)");
        peer.setFilters(new InputFilter[]{new InputFilter.LengthFilter(39)});
        new AlertDialog.Builder(activity).setTitle("Prepare registered owner device")
            .setMessage("Generate or retrieve this app's non-exportable AndroidKeyStore signing key. Only its public key, UUID and IPv6 are copied; approve them locally on the Pi. No remote enrollment.")
            .setView(peer).setNegativeButton("Cancel",null).setPositiveButton("Show public record",(d,w)->{
                try{
                    BoundOwnerKey key=BoundOwnerKey.getOrCreate(activity);String record=key.record(peer.getText().toString().trim());
                    new AlertDialog.Builder(activity).setTitle("Public device enrollment record")
                        .setMessage(record+"\n\nSPKI SHA-256: "+key.fingerprint())
                        .setNegativeButton("Close",null).setPositiveButton("Copy public record",(a,b)->{
                            ClipboardManager clipboard=(ClipboardManager)activity.getSystemService(Context.CLIPBOARD_SERVICE);
                            if(clipboard!=null)clipboard.setPrimaryClip(ClipData.newPlainText("LFC public enrollment record",record));
                        }).show();
                }catch(Exception ex){Toast.makeText(activity,"Device enrollment not prepared. Check IPv6 and existing key.",Toast.LENGTH_LONG).show();}
            }).show();
    }
    static void connect(Activity activity,Runnable accepted){
        LinearLayout fields=new LinearLayout(activity);fields.setOrientation(LinearLayout.VERTICAL);
        EditText profile=new EditText(activity);profile.setHint("Approved public IPv6 owner profile JSON");
        profile.setMaxLines(6);profile.setFilters(new InputFilter[]{new InputFilter.LengthFilter(32768)});fields.addView(profile);
        EditText fingerprint=new EditText(activity);fingerprint.setHint("Independent server CA SHA-256");fingerprint.setSingleLine(true);
        fingerprint.setFilters(new InputFilter[]{new InputFilter.LengthFilter(64)});fields.addView(fingerprint);
        new AlertDialog.Builder(activity).setTitle("Connect registered IPv6 owner device")
            .setMessage("Use the public profile printed by the locally approved owner device fixture. Confirm its server CA SHA-256 independently. No private proof in this profile.")
            .setView(fields).setNegativeButton("Cancel",null).setPositiveButton("Use registered profile",(d,w)->{
                try{RuntimeOwnerBench.selectBound(activity,profile.getText().toString(),fingerprint.getText().toString().trim());accepted.run();}
                catch(Exception ex){Toast.makeText(activity,"Registered profile or local key denied.",Toast.LENGTH_LONG).show();}
            }).show();
    }
}
