package lfc.owner.android.api;
import java.nio.file.Files;
import java.nio.file.Path;
public final class Round4ReportViewTest {
    public static void main(String[] args){
        try {
            if(args.length!=1)throw new IllegalArgumentException("Fixture required");
            byte[] bytes=Files.readAllBytes(Path.of(args[0]));
            if(bytes.length>16384)throw new IllegalArgumentException("Fixture invalid");
            System.out.print(ReportView.render(Json.parse(bytes),"11111111-1111-4111-8111-111111111111",1000L));
        } catch(Exception denied){System.exit(2);}
    }
}
