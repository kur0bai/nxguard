import DOMPurify from "isomorphic-dompurify";

export default function Page({ bio }: { bio: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />;
}
