package lfc.owner.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputFilter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;

/** Import an approved public profile with TWO independent pins, never credentials. */
final class RegisteredOwnerSetup {
    private RegisteredOwnerSetup(){}
    static void open(Activity activity,Runnable accepted){
        LinearLayout fields=new LinearLayout(activity);fields.setOrientation(LinearLayout.VERTICAL);
        EditText record=new EditText(activity);record.setHint("Registered Android public profile JSON");record.setMaxLines(6);
        record.setSaveEnabled(false);record.setFilters(new InputFilter[]{new InputFilter.LengthFilter(32768)});fields.addView(record);
        EditText ca=new EditText(activity);ca.setHint("Independent certificate SHA-256");ca.setSingleLine(true);ca.setSaveEnabled(false);
        ca.setFilters(new InputFilter[]{new InputFilter.LengthFilter(64)});fields.addView(ca);
        EditText pin=new EditText(activity);pin.setHint("Independent registered profile SHA-256");pin.setSingleLine(true);pin.setSaveEnabled(false);
        pin.setFilters(new InputFilter[]{new InputFilter.LengthFilter(64)});fields.addView(pin);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Import stable owner status profile")
            .setMessage("Use your separately approved public record and both independently confirmed SHA-256 fingerprints. Only public trust is remembered. Fresh owner password and authenticator code are required every session.")
            .setView(fields).setNegativeButton("Cancel",null).setPositiveButton("Verify and save",null).create();
        dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{RegisteredOwnerStore.save(activity,record.getText().toString(),ca.getText().toString().trim(),pin.getText().toString().trim());dialog.dismiss();accepted.run();}
            catch(Exception denied){Toast.makeText(activity,"Public profile, independent pins or local key denied.",Toast.LENGTH_LONG).show();}
        }));dialog.show();
    }
}
