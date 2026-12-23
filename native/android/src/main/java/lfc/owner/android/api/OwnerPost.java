package lfc.owner.android.api;
import java.io.IOException;
import java.util.Map;
interface OwnerPost {
    Map<String,Object> post(String command,String proof,Map<String,Object> data)throws IOException;
}
