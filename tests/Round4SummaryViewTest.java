package lfc.owner.android.api;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
public final class Round4SummaryViewTest {
    public static void main(String[] args){
        try {
            if(args.length!=1)throw new IllegalArgumentException("Fixture required");
            byte[] bytes=Files.readAllBytes(Path.of(args[0]));
            if(bytes.length>16384)throw new IllegalArgumentException("Fixture invalid");
            System.out.print(OwnerPresentation.summary((Map<?,?>)Json.parse(bytes)));
        } catch(Exception denied){System.exit(2);}
    }
}
